"""Zero-dependency OpenAI-compatible client, prompt builder, and sanitized VCR cassette store."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from wholeaudit.models import (
    VERSION,
    AuditReport,
    AuditUsage,
    PackedRepo,
    PricingConfig,
    ValidationError,
    WholeAuditError,
    reject_nonfinite_json,
    validate_finite_float,
    validate_int,
)
from wholeaudit.verifier import build_and_verify_findings, extract_findings_json, summarize_findings

DEFAULT_BASE_URL = "https://api.subq.ai/v1"
DEFAULT_MODEL = "subq-savant-1.4"
RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504, 529}

AUDIT_SYSTEM_PROMPT = """You are a principal software architect and security auditor performing a whole-repository cross-file audit.
You have been given the entire repository with 1-indexed line numbers (e.g., `0042 | code`) and optional recent git history.

Focus ONLY on high-signal, concrete, cross-file or systemic issues that single-file linters miss:
- `invariant`: broken invariants or mismatched assumptions across modules
- `doc_drift`: README/docs/CLI help contradicting actual code behavior, flags, or defaults
- `security`: trust-boundary leaks, injection vectors, unsafe path traversal, secret handling flaws
- `api_contract`: broken exports, mismatched signatures, schema or return-type mismatches
- `reliability`: silent failure modes, resource leaks, unhandled edge cases, race conditions
- `dead_code`: orphaned modules, unreachable branches, unused public surfaces

CRITICAL GROUNDING RULES:
1. Every finding MUST cite exact `file` paths (verbatim from `=== FILE: ... ===`), exact 1-indexed `line_start` and `line_end`, and a verbatim `quote` copied directly from those lines.
2. Never invent files, symbols, or line numbers. Prefer 4 to 10 high-confidence findings over noisy guesses.
3. Return ONLY a single valid JSON object (no markdown fences or prose) with schema:
{
  "findings": [
    {
      "id": "WA-001",
      "title": "Concise issue title",
      "severity": "critical|high|medium|low|info",
      "category": "invariant|doc_drift|security|api_contract|reliability|dead_code",
      "summary": "Clear explanation of the cross-file issue and its concrete impact.",
      "recommendation": "Actionable fix.",
      "evidence": [
        {
          "file": "path/to/file.py",
          "line_start": 42,
          "line_end": 45,
          "quote": "verbatim substring from those lines"
        }
      ]
    }
  ]
}"""


@dataclass(frozen=True)
class RawAuditResponse:
    """Raw completion content + observed streaming usage/timing."""

    content: str
    prompt_tokens: int
    cached_tokens: int
    completion_tokens: int
    reasoning_tokens: int
    ttft_s: float
    total_latency_s: float
    finish_reason: str | None = None


def _raise_if_reasoning_exhausted(
    content: str,
    *,
    finish_reason: str | None,
    completion_tokens: int,
    reasoning_tokens: int,
) -> None:
    """Fail loudly when the completion budget was spent without producing output."""
    reasoning_only = completion_tokens > 0 and reasoning_tokens >= completion_tokens
    if not content.strip() and (finish_reason == "length" or reasoning_only):
        raise WholeAuditError(
            "Model exhausted completion token budget before producing output "
            f"(finish_reason={finish_reason!r}, completion_tokens={completion_tokens}, "
            f"reasoning_tokens={reasoning_tokens}); increase --max-tokens or lower --reasoning-effort."
        )


def audit_fingerprint(repo_sha256: str, model: str, effort: str | None, focus: str) -> str:
    h = hashlib.sha256()
    h.update(f"{repo_sha256}|{model}|{effort or ''}|{focus}".encode())
    return h.hexdigest()[:24]


def _redact_url(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _scrub_secret(text: str, secret: str) -> str:
    if secret:
        return text.replace(secret, "[REDACTED]")
    return text


def _extract_text_content(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        chunks: list[str] = []
        for item in content:
            if isinstance(item, str):
                chunks.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                chunks.append(item["text"])
        return "".join(chunks)
    return str(content)


class CassetteStore:
    """Sanitized JSONL VCR cassette store (never stores secrets or repository source)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._entries: dict[str, dict[str, Any]] = {}
        if path.exists():
            with path.open("r", encoding="utf-8-sig") as fh:
                for lineno, line in enumerate(fh, start=1):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    rec = json.loads(stripped, parse_constant=reject_nonfinite_json)
                    if not isinstance(rec, dict):
                        raise ValidationError(
                            f"Cassette entry at {path}:{lineno} must be a JSON object."
                        )
                    fp = rec.get("fingerprint")
                    if isinstance(fp, str):
                        self._entries[fp] = rec

    def get(self, fingerprint: str) -> RawAuditResponse | None:
        rec = self._entries.get(fingerprint)
        if not rec:
            return None
        fr = rec.get("finish_reason")
        return RawAuditResponse(
            content=str(rec.get("content") or ""),
            prompt_tokens=validate_int(rec.get("prompt_tokens", 0), "prompt_tokens", min_value=0),
            cached_tokens=validate_int(rec.get("cached_tokens", 0), "cached_tokens", min_value=0),
            completion_tokens=validate_int(
                rec.get("completion_tokens", 0), "completion_tokens", min_value=0
            ),
            reasoning_tokens=validate_int(
                rec.get("reasoning_tokens", 0), "reasoning_tokens", min_value=0
            ),
            ttft_s=validate_finite_float(rec.get("ttft_s", 0.0), "ttft_s", min_value=0.0),
            total_latency_s=validate_finite_float(
                rec.get("total_latency_s", 0.0), "total_latency_s", min_value=0.0
            ),
            finish_reason=fr if isinstance(fr, str) else None,
        )

    def record(self, fingerprint: str, repo_name: str, resp: RawAuditResponse) -> None:
        ttft = validate_finite_float(resp.ttft_s, "ttft_s", min_value=0.0)
        total_dt = validate_finite_float(resp.total_latency_s, "total_latency_s", min_value=0.0)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        entry: dict[str, Any] = {
            "fingerprint": fingerprint,
            "repo_name": repo_name,
            "content": resp.content,
            "prompt_tokens": validate_int(resp.prompt_tokens, "prompt_tokens", min_value=0),
            "cached_tokens": validate_int(resp.cached_tokens, "cached_tokens", min_value=0),
            "completion_tokens": validate_int(
                resp.completion_tokens, "completion_tokens", min_value=0
            ),
            "reasoning_tokens": validate_int(
                resp.reasoning_tokens, "reasoning_tokens", min_value=0
            ),
            "ttft_s": round(ttft, 4),
            "total_latency_s": round(total_dt, 4),
        }
        if resp.finish_reason is not None:
            entry["finish_reason"] = resp.finish_reason
        self._entries[fingerprint] = entry
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry, allow_nan=False) + "\n")


class OpenAICompatClient:
    """Zero-dependency OpenAI-compatible Chat Completions client (reasoning-model safe)."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str = "",
        timeout_s: float = 300.0,
        max_retries: int = 3,
        stream: bool = True,
        user_agent: str | None = None,
    ) -> None:
        parsed_url = urllib.parse.urlsplit(base_url.strip())
        if parsed_url.scheme.lower() not in {"http", "https"} or not parsed_url.netloc:
            raise ValidationError(f"base_url must be an http(s) URL, got {base_url!r}")
        self.base_url = base_url.strip().rstrip("/")
        self.api_key = api_key
        self.timeout_s = validate_finite_float(timeout_s, "timeout_s", min_value=0.1)
        self.max_retries = validate_int(max_retries, "max_retries", min_value=0)
        self.stream = stream
        self.user_agent = user_agent or os.environ.get(
            "WHOLEAUDIT_USER_AGENT", f"wholeaudit/{VERSION}"
        )

    def complete(
        self,
        *,
        model: str,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 24576,
        reasoning_effort: str | None = "low",
    ) -> RawAuditResponse:
        validated_max_tokens = validate_int(max_tokens, "max_tokens", min_value=1)
        body: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": validated_max_tokens,
        }
        if reasoning_effort:
            body["reasoning_effort"] = reasoning_effort
        if self.stream:
            body["stream"] = True
            body["stream_options"] = {"include_usage": True}

        url = f"{self.base_url}/chat/completions"
        safe_url = _redact_url(url)
        payload = json.dumps(body, allow_nan=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": self.user_agent,
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
            t0 = time.perf_counter()
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                    if self.stream:
                        return self._parse_stream(resp, t0)
                    raw_text = resp.read().decode("utf-8", errors="replace")
                    return self._parse_non_stream(raw_text, time.perf_counter() - t0)
            except urllib.error.HTTPError as exc:
                try:
                    err_body = _scrub_secret(
                        exc.read().decode("utf-8", errors="replace")[:500], self.api_key
                    )
                finally:
                    exc.close()
                last_err = WholeAuditError(f"HTTP {exc.code} from {safe_url}: {err_body}")
                if exc.code in RETRYABLE_HTTP_CODES and attempt < self.max_retries:
                    time.sleep((1.5 * (2**attempt)) + random.uniform(0.1, 0.5))
                    continue
                raise last_err from exc
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                err_msg = _scrub_secret(str(exc), self.api_key)
                last_err = WholeAuditError(f"Network error calling {safe_url}: {err_msg}")
                if attempt < self.max_retries:
                    time.sleep((1.5 * (2**attempt)) + random.uniform(0.1, 0.5))
                    continue
                raise last_err from exc

        raise last_err or WholeAuditError("Audit request failed after retries.")

    @staticmethod
    def _extract_usage(usage: dict[str, Any] | None) -> tuple[int, int, int, int]:
        if not isinstance(usage, dict):
            return 0, 0, 0, 0

        def _non_neg_int(val: Any, name: str) -> int:
            if val is None:
                return 0
            try:
                return validate_int(val, name, min_value=0)
            except ValidationError:
                return 0

        p = _non_neg_int(usage.get("prompt_tokens"), "prompt_tokens")
        out = _non_neg_int(usage.get("completion_tokens"), "completion_tokens")
        pd = usage.get("prompt_tokens_details")
        cd = usage.get("completion_tokens_details")
        cached_val = (
            pd.get("cached_tokens")
            if isinstance(pd, dict) and pd.get("cached_tokens") is not None
            else usage.get("cached_tokens")
        )
        reason_val = (
            cd.get("reasoning_tokens")
            if isinstance(cd, dict) and cd.get("reasoning_tokens") is not None
            else usage.get("reasoning_tokens")
        )
        cached = _non_neg_int(cached_val, "cached_tokens")
        reason = _non_neg_int(reason_val, "reasoning_tokens")
        return p, cached, out, reason

    def _parse_non_stream(self, raw_text: str, dt: float) -> RawAuditResponse:
        try:
            obj = json.loads(raw_text, parse_constant=reject_nonfinite_json)
        except (json.JSONDecodeError, ValidationError) as exc:
            raise WholeAuditError(f"Invalid JSON response from API: {exc}") from exc
        if not isinstance(obj, dict):
            raise WholeAuditError("API response JSON must be an object.")
        if obj.get("error"):
            raise WholeAuditError(f"API returned error: {obj['error']}")
        choices = obj.get("choices")
        content = ""
        finish_reason: str | None = None
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            fr = choices[0].get("finish_reason")
            finish_reason = fr if isinstance(fr, str) else None
            msg = choices[0].get("message")
            if isinstance(msg, dict):
                content = _extract_text_content(msg.get("content"))
        p, cached, out, reason = self._extract_usage(obj.get("usage"))
        _raise_if_reasoning_exhausted(
            content,
            finish_reason=finish_reason,
            completion_tokens=out,
            reasoning_tokens=reason,
        )
        return RawAuditResponse(
            content, p, cached, out, reason, round(dt, 4), round(dt, 4), finish_reason=finish_reason
        )

    def _parse_stream(self, resp: Iterable[bytes], t0: float) -> RawAuditResponse:
        parts: list[str] = []
        non_sse_lines: list[str] = []
        saw_sse = False
        finish_reason: str | None = None
        ttft: float | None = None
        usage_obj: dict[str, Any] | None = None
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line.startswith("data:"):
                if line and not saw_sse and len(non_sse_lines) < 200:
                    non_sse_lines.append(line)
                continue
            saw_sse = True
            chunk_str = line[5:].strip()
            if not chunk_str or chunk_str == "[DONE]":
                continue
            try:
                chunk = json.loads(chunk_str, parse_constant=reject_nonfinite_json)
            except (json.JSONDecodeError, ValidationError):
                continue
            if not isinstance(chunk, dict):
                continue
            if chunk.get("error"):
                raise WholeAuditError(f"API stream error: {chunk['error']}")
            if isinstance(chunk.get("usage"), dict):
                usage_obj = chunk["usage"]
            choices = chunk.get("choices")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                fr = choices[0].get("finish_reason")
                if isinstance(fr, str):
                    finish_reason = fr
                delta = choices[0].get("delta")
                if isinstance(delta, dict):
                    piece = delta.get("content")
                    text_piece = _extract_text_content(piece) if piece is not None else ""
                    if text_piece:
                        if ttft is None:
                            ttft = time.perf_counter() - t0
                        parts.append(text_piece)
                    elif ttft is None and delta.get("role"):
                        ttft = time.perf_counter() - t0
        total_dt = time.perf_counter() - t0
        if not saw_sse and non_sse_lines:
            joined = "\n".join(non_sse_lines)
            if joined.lstrip().startswith("{"):
                return self._parse_non_stream(joined, total_dt)
        content = "".join(parts)
        p, cached, out, reason = self._extract_usage(usage_obj)
        _raise_if_reasoning_exhausted(
            content,
            finish_reason=finish_reason,
            completion_tokens=out,
            reasoning_tokens=reason,
        )
        if ttft is None:
            ttft = total_dt
        return RawAuditResponse(
            content,
            p,
            cached,
            out,
            reason,
            round(ttft, 4),
            round(total_dt, 4),
            finish_reason=finish_reason,
        )


def run_audit(
    packed: PackedRepo,
    *,
    model: str = DEFAULT_MODEL,
    base_url: str = DEFAULT_BASE_URL,
    client: OpenAICompatClient | None = None,
    pricing: PricingConfig | None = None,
    reasoning_effort: str | None = "low",
    max_tokens: int = 24576,
    focus: str = "all",
    shift_tolerance: int = 5,
    strict_grounding: bool = False,
    record_cassette: Path | None = None,
    replay_cassette: Path | None = None,
) -> AuditReport:
    """Execute a whole-repo audit (live or cassette replay) and verify all citations locally."""
    max_tokens = validate_int(max_tokens, "max_tokens", min_value=1)
    shift_tolerance = validate_int(shift_tolerance, "shift_tolerance", min_value=0)
    pricing_cfg = pricing or PricingConfig()
    fp = audit_fingerprint(packed.content_sha256, model, reasoning_effort, focus)

    user_prompt = (
        f"Audit focus: {focus}.\n"
        f"Analyze the repository snapshot below and return verified cross-file findings as JSON.\n\n"
        f"{packed.rendered_text}"
    )

    if replay_cassette is not None:
        store = CassetteStore(replay_cassette)
        raw = store.get(fp)
        if raw is None:
            raise WholeAuditError(f"Cassette miss for repo {packed.repo_name!r} (fp={fp}).")
    else:
        if client is None:
            raise WholeAuditError("Live client is required when replay_cassette is not provided.")
        raw = client.complete(
            model=model,
            system_prompt=AUDIT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            max_tokens=max_tokens,
            reasoning_effort=reasoning_effort,
        )
        if record_cassette is not None:
            CassetteStore(record_cassette).record(fp, packed.repo_name, raw)

    _raise_if_reasoning_exhausted(
        raw.content,
        finish_reason=raw.finish_reason,
        completion_tokens=raw.completion_tokens,
        reasoning_tokens=raw.reasoning_tokens,
    )
    if raw.finish_reason == "length":
        raise WholeAuditError(
            "Model output was truncated at max_tokens "
            f"(finish_reason='length', completion_tokens={raw.completion_tokens}, "
            f"reasoning_tokens={raw.reasoning_tokens}); increase --max-tokens or lower --reasoning-effort."
        )
    try:
        raw_findings = extract_findings_json(raw.content, strict=True)
    except WholeAuditError as exc:
        if raw.completion_tokens > 0 and raw.reasoning_tokens >= raw.completion_tokens:
            raise WholeAuditError(
                "Model output was truncated before valid findings JSON completed "
                f"(finish_reason={raw.finish_reason!r}, completion_tokens={raw.completion_tokens}, "
                f"reasoning_tokens={raw.reasoning_tokens}); increase --max-tokens or lower --reasoning-effort."
            ) from exc
        raise
    verified_findings = build_and_verify_findings(
        raw_findings,
        Path(packed.root_path),
        shift_tolerance=shift_tolerance,
        strict_grounding=strict_grounding,
    )
    summary = summarize_findings(verified_findings)
    usage = AuditUsage(
        prompt_tokens=raw.prompt_tokens,
        cached_tokens=raw.cached_tokens,
        completion_tokens=raw.completion_tokens,
        reasoning_tokens=raw.reasoning_tokens,
        ttft_s=raw.ttft_s,
        total_latency_s=raw.total_latency_s,
        estimated_cost_usd=pricing_cfg.estimate_cost(
            raw.prompt_tokens, raw.cached_tokens, raw.completion_tokens
        ),
    )

    return AuditReport(
        schema_version="1.0",
        repo_name=packed.repo_name,
        model=model,
        base_url=_redact_url(base_url),
        reasoning_effort=reasoning_effort,
        created_at=datetime.now(UTC).isoformat(timespec="seconds"),
        files_packed=len(packed.files),
        files_skipped=len(packed.skipped_files),
        git_log_included=packed.git_log_included,
        repo_sha256=packed.content_sha256,
        usage=usage,
        findings=verified_findings,
        summary=summary,
    )
