"""Core data models, validation helpers, and pricing for wholeaudit."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any

VERSION = "0.1.0"
SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITIES)}
CATEGORIES = (
    "invariant",
    "doc_drift",
    "security",
    "api_contract",
    "reliability",
    "dead_code",
)
VALID_EFFORTS = ("low", "medium", "high", "max")


class WholeAuditError(Exception):
    """Base exception for wholeaudit."""


class ValidationError(WholeAuditError, ValueError):
    """Raised on invalid CLI flags, numeric parameters, or malformed reports."""


def reject_nonfinite_json(token: str) -> Any:
    """Reject NaN/Infinity constants during JSON parsing."""
    raise ValidationError(f"Non-finite JSON constant is not allowed: {token}")


def validate_finite_float(
    value: Any,
    name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    """Validate and return a finite float within optional inclusive bounds."""
    if isinstance(value, bool):
        raise ValidationError(f"{name} must be a finite number, got {value!r}")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{name} must be a finite number, got {value!r}") from exc
    if not math.isfinite(parsed):
        raise ValidationError(f"{name} must be finite, got {value!r}")
    if min_value is not None and parsed < min_value:
        raise ValidationError(f"{name} must be >= {min_value}, got {parsed}")
    if max_value is not None and parsed > max_value:
        raise ValidationError(f"{name} must be <= {max_value}, got {parsed}")
    return parsed


def validate_int(
    value: Any,
    name: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Validate and return an integer within optional inclusive bounds."""
    if isinstance(value, bool) or value is None:
        raise ValidationError(f"{name} must be an integer, got {value!r}")
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValidationError(f"{name} must be an integer, got {value!r}")
        parsed = int(value)
    elif isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = int(value.strip())
        except ValueError as exc:
            raise ValidationError(f"{name} must be an integer, got {value!r}") from exc
    else:
        raise ValidationError(f"{name} must be an integer, got {value!r}")
    if min_value is not None and parsed < min_value:
        raise ValidationError(f"{name} must be >= {min_value}, got {parsed}")
    if max_value is not None and parsed > max_value:
        raise ValidationError(f"{name} must be <= {max_value}, got {parsed}")
    return parsed


@dataclass(frozen=True)
class PricingConfig:
    """Per-1M-token USD pricing configuration (defaults match SubQ Savant 1.4)."""

    input_per_1m: float = 0.10
    cached_input_per_1m: float = 0.01
    output_per_1m: float = 0.50

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "input_per_1m",
            validate_finite_float(self.input_per_1m, "input_per_1m", min_value=0.0),
        )
        object.__setattr__(
            self,
            "cached_input_per_1m",
            validate_finite_float(self.cached_input_per_1m, "cached_input_per_1m", min_value=0.0),
        )
        object.__setattr__(
            self,
            "output_per_1m",
            validate_finite_float(self.output_per_1m, "output_per_1m", min_value=0.0),
        )

    def estimate_cost(
        self, prompt_tokens: int, cached_tokens: int, completion_tokens: int
    ) -> float:
        p = validate_int(prompt_tokens, "prompt_tokens")
        c = validate_int(cached_tokens, "cached_tokens")
        out = validate_int(completion_tokens, "completion_tokens")
        uncached = max(0, p - max(0, c))
        cached = min(max(0, p), max(0, c))
        try:
            cost = (
                (uncached / 1_000_000.0) * self.input_per_1m
                + (cached / 1_000_000.0) * self.cached_input_per_1m
                + (max(0, out) / 1_000_000.0) * self.output_per_1m
            )
        except OverflowError as exc:
            raise ValidationError("Token count overflows float precision.") from exc
        return round(cost, 6)


@dataclass(frozen=True)
class PackedFile:
    """Metadata for a single file included in a packed repository snapshot."""

    rel_path: str
    line_count: int
    char_count: int
    estimated_tokens: int
    tier: str


@dataclass(frozen=True)
class PackedRepo:
    """Line-numbered whole-repository snapshot ready for mega-context auditing."""

    repo_name: str
    root_path: str
    files: list[PackedFile]
    skipped_files: list[str]
    git_log_included: bool
    estimated_tokens: int
    content_sha256: str
    rendered_text: str


@dataclass(frozen=True)
class EvidenceCitation:
    """A single file:line citation attached to an audit finding, plus verification status."""

    file: str
    line_start: int
    line_end: int
    quote: str
    status: str = (
        "unverified"  # exact | shifted | path_only | missing_file | out_of_range | unverified
    )
    verified_line_start: int | None = None
    verified_line_end: int | None = None
    actual_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuditFinding:
    """A single cross-file finding with local grounding verification metadata."""

    finding_id: str
    title: str
    severity: str
    category: str
    summary: str
    recommendation: str
    evidence: list[EvidenceCitation] = field(default_factory=list)
    verified: bool = False
    grounding_ratio: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuditUsage:
    """Token usage, timing, and cost metrics for an audit pass."""

    prompt_tokens: int
    cached_tokens: int
    completion_tokens: int
    reasoning_tokens: int
    ttft_s: float
    total_latency_s: float
    estimated_cost_usd: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuditReport:
    """Complete verified whole-repository audit report."""

    schema_version: str
    repo_name: str
    model: str
    base_url: str
    reasoning_effort: str | None
    created_at: str
    files_packed: int
    files_skipped: int
    git_log_included: bool
    repo_sha256: str
    usage: AuditUsage
    findings: list[AuditFinding]
    summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "repo_name": self.repo_name,
            "model": self.model,
            "base_url": self.base_url,
            "reasoning_effort": self.reasoning_effort,
            "created_at": self.created_at,
            "files_packed": self.files_packed,
            "files_skipped": self.files_skipped,
            "git_log_included": self.git_log_included,
            "repo_sha256": self.repo_sha256,
            "usage": self.usage.to_dict(),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AuditReport:
        if not isinstance(raw, dict):
            raise ValidationError("Audit report root must be a JSON object.")
        raw_usage = raw.get("usage")
        if raw_usage is None:
            u: dict[str, Any] = {}
        elif isinstance(raw_usage, dict):
            u = raw_usage
        else:
            raise ValidationError("Audit report 'usage' must be an object.")
        usage = AuditUsage(
            prompt_tokens=validate_int(
                u.get("prompt_tokens", 0), "usage.prompt_tokens", min_value=0
            ),
            cached_tokens=validate_int(
                u.get("cached_tokens", 0), "usage.cached_tokens", min_value=0
            ),
            completion_tokens=validate_int(
                u.get("completion_tokens", 0), "usage.completion_tokens", min_value=0
            ),
            reasoning_tokens=validate_int(
                u.get("reasoning_tokens", 0), "usage.reasoning_tokens", min_value=0
            ),
            ttft_s=validate_finite_float(u.get("ttft_s", 0.0), "usage.ttft_s", min_value=0.0),
            total_latency_s=validate_finite_float(
                u.get("total_latency_s", 0.0), "usage.total_latency_s", min_value=0.0
            ),
            estimated_cost_usd=validate_finite_float(
                u.get("estimated_cost_usd", 0.0), "usage.estimated_cost_usd", min_value=0.0
            ),
        )
        findings_raw = raw.get("findings")
        if not isinstance(findings_raw, list):
            raise ValidationError("Audit report 'findings' must be a list.")
        findings: list[AuditFinding] = []
        for idx, item in enumerate(findings_raw):
            if not isinstance(item, dict):
                raise ValidationError(f"findings[{idx}] must be an object.")
            ev_raw = item.get("evidence")
            if ev_raw is None:
                ev_raw_list: list[Any] = []
            elif isinstance(ev_raw, list):
                ev_raw_list = ev_raw
            else:
                raise ValidationError(f"findings[{idx}].evidence must be a list.")
            ev_list: list[EvidenceCitation] = []
            for ev_idx, ev in enumerate(ev_raw_list):
                if not isinstance(ev, dict):
                    raise ValidationError(f"findings[{idx}].evidence[{ev_idx}] must be an object.")
                v_ls = ev.get("verified_line_start")
                v_le = ev.get("verified_line_end")
                ev_list.append(
                    EvidenceCitation(
                        file=str(ev.get("file") or ""),
                        line_start=validate_int(
                            ev.get("line_start", 1),
                            f"findings[{idx}].evidence[{ev_idx}].line_start",
                            min_value=0,
                        ),
                        line_end=validate_int(
                            ev.get("line_end", ev.get("line_start", 1)),
                            f"findings[{idx}].evidence[{ev_idx}].line_end",
                            min_value=0,
                        ),
                        quote=str(ev.get("quote") or ""),
                        status=str(ev.get("status") or "unverified"),
                        verified_line_start=(
                            validate_int(
                                v_ls,
                                f"findings[{idx}].evidence[{ev_idx}].verified_line_start",
                                min_value=0,
                            )
                            if v_ls is not None
                            else None
                        ),
                        verified_line_end=(
                            validate_int(
                                v_le,
                                f"findings[{idx}].evidence[{ev_idx}].verified_line_end",
                                min_value=0,
                            )
                            if v_le is not None
                            else None
                        ),
                        actual_snippet=str(ev.get("actual_snippet") or ""),
                    )
                )
            findings.append(
                AuditFinding(
                    finding_id=str(item.get("finding_id") or f"WA-{idx + 1:03d}"),
                    title=str(item.get("title") or "Untitled finding"),
                    severity=str(item.get("severity") or "medium").lower(),
                    category=str(item.get("category") or "invariant").lower(),
                    summary=str(item.get("summary") or ""),
                    recommendation=str(item.get("recommendation") or ""),
                    evidence=ev_list,
                    verified=bool(item.get("verified", False)),
                    grounding_ratio=validate_finite_float(
                        item.get("grounding_ratio", 0.0),
                        f"findings[{idx}].grounding_ratio",
                        min_value=0.0,
                        max_value=1.0,
                    ),
                )
            )

        effort = raw.get("reasoning_effort")
        if effort is not None and not isinstance(effort, str):
            raise ValidationError("Audit report 'reasoning_effort' must be a string or null.")

        raw_summary = raw.get("summary")
        if raw_summary is None:
            summary: dict[str, Any] = {}
        elif isinstance(raw_summary, dict):
            summary = dict(raw_summary)
            for key in (
                "total_findings",
                "verified_findings",
                "unverified_findings",
                "total_citations",
                "grounded_citations",
            ):
                if key in summary and summary[key] is not None:
                    summary[key] = validate_int(summary[key], f"summary.{key}", min_value=0)
            for key in ("finding_verification_rate", "citation_grounding_rate"):
                if key in summary and summary[key] is not None:
                    summary[key] = validate_finite_float(
                        summary[key], f"summary.{key}", min_value=0.0, max_value=1.0
                    )
        else:
            raise ValidationError("Audit report 'summary' must be an object.")

        return cls(
            schema_version=str(raw.get("schema_version") or "1.0"),
            repo_name=str(raw.get("repo_name") or "unknown"),
            model=str(raw.get("model") or "unknown"),
            base_url=str(raw.get("base_url") or ""),
            reasoning_effort=effort,
            created_at=str(raw.get("created_at") or ""),
            files_packed=validate_int(raw.get("files_packed", 0), "files_packed", min_value=0),
            files_skipped=validate_int(raw.get("files_skipped", 0), "files_skipped", min_value=0),
            git_log_included=bool(raw.get("git_log_included", False)),
            repo_sha256=str(raw.get("repo_sha256") or ""),
            usage=usage,
            findings=findings,
            summary=summary,
        )
