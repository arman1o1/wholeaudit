"""Local citation grounding verifier for wholeaudit findings."""

from __future__ import annotations

import json
import os
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

from wholeaudit.models import (
    CATEGORIES,
    SEVERITIES,
    SEVERITY_RANK,
    AuditFinding,
    EvidenceCitation,
    ValidationError,
    WholeAuditError,
    reject_nonfinite_json,
    validate_int,
)


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _loads_strict(text: str) -> Any:
    return json.loads(text, parse_constant=reject_nonfinite_json)


def _extract_braced_candidates(text: str) -> list[str]:
    candidates: list[str] = []
    pairs = [("{", "}"), ("[", "]")]
    spans: list[tuple[int, str, str]] = []
    for open_ch, close_ch in pairs:
        pos = text.find(open_ch)
        if pos != -1:
            spans.append((pos, open_ch, close_ch))
    spans.sort(key=lambda item: item[0])
    for start, _, close_ch in spans:
        end = text.rfind(close_ch)
        if end > start:
            candidates.append(text[start : end + 1])
    return candidates


def extract_findings_json(raw_text: str, *, strict: bool = False) -> list[dict[str, Any]]:
    """Extract a list of finding dicts from raw model output (tolerating code fences).

    When ``strict=True``, empty output, unparseable/truncated JSON, or unexpected JSON
    shapes raise ``WholeAuditError`` instead of silently returning ``[]``.
    """
    cleaned = raw_text.strip()
    if not cleaned:
        if strict:
            raise WholeAuditError("Model returned empty output instead of findings JSON.")
        return []

    candidates: list[str] = [cleaned]
    for pattern in (
        r"```(?:json)?\s*(\{.*\}|\[.*\])\s*```",
        r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```",
    ):
        fence = re.search(pattern, cleaned, flags=re.DOTALL | re.IGNORECASE)
        if fence:
            candidates.append(fence.group(1).strip())
    candidates.extend(_extract_braced_candidates(cleaned))

    parsed: Any = None
    parsed_ok = False
    for cand in candidates:
        try:
            parsed = _loads_strict(cand)
            parsed_ok = True
            break
        except (json.JSONDecodeError, ValidationError):
            continue

    if not parsed_ok:
        if strict:
            raise WholeAuditError(
                "Model output did not contain valid findings JSON; response may be truncated or malformed."
            )
        return []

    if isinstance(parsed, dict):
        findings_val = parsed.get("findings")
        if isinstance(findings_val, list):
            if strict and any(not isinstance(item, dict) for item in findings_val):
                raise WholeAuditError("Each entry in model JSON 'findings' must be a JSON object.")
            return [item for item in findings_val if isinstance(item, dict)]
        if strict:
            raise WholeAuditError(
                "Model JSON object must contain a 'findings' list (got keys: "
                + ", ".join(sorted(str(k) for k in parsed))
                + ")."
            )
        return []

    if isinstance(parsed, list):
        if strict and any(not isinstance(item, dict) for item in parsed):
            raise WholeAuditError("Each entry in model JSON findings array must be a JSON object.")
        return [item for item in parsed if isinstance(item, dict)]

    if strict:
        raise WholeAuditError(
            f"Model JSON root must be an object or array of findings, got {type(parsed).__name__}."
        )
    return []


def verify_citation(
    repo_root: Path,
    citation: EvidenceCitation,
    *,
    shift_tolerance: int = 5,
) -> EvidenceCitation:
    """Verify a file:line:quote citation against the repository on disk."""
    shift_tolerance = max(0, shift_tolerance)
    rel = citation.file.strip().replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]

    def _missing() -> EvidenceCitation:
        return EvidenceCitation(
            file=rel,
            line_start=citation.line_start,
            line_end=citation.line_end,
            quote=citation.quote,
            status="missing_file",
        )

    if not rel or "\x00" in rel or Path(rel).is_absolute() or os.path.splitdrive(rel)[0]:
        return _missing()

    try:
        root_resolved = repo_root.resolve()
        cand_path = (root_resolved / rel).resolve()
        root_norm = os.path.normcase(str(root_resolved))
        cand_norm = os.path.normcase(str(cand_path))
        inside = os.path.commonpath([root_norm, cand_norm]) == root_norm
        is_file = inside and cand_path.is_file()
    except (OSError, ValueError):
        return _missing()

    if not is_file:
        return _missing()

    try:
        lines = cand_path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError:
        return _missing()

    total = len(lines)
    l_start = max(1, citation.line_start)
    l_end = max(l_start, citation.line_end)
    if l_start > total:
        return EvidenceCitation(
            file=rel,
            line_start=l_start,
            line_end=l_end,
            quote=citation.quote,
            status="out_of_range",
        )
    l_end = min(l_end, total)

    exact_slice = "\n".join(lines[l_start - 1 : l_end])
    norm_quote = _norm(citation.quote)

    if not norm_quote:
        return EvidenceCitation(
            file=rel,
            line_start=l_start,
            line_end=l_end,
            quote=citation.quote,
            status="path_only",
            verified_line_start=l_start,
            verified_line_end=l_end,
            actual_snippet=exact_slice[:300],
        )

    if norm_quote in _norm(exact_slice):
        return EvidenceCitation(
            file=rel,
            line_start=l_start,
            line_end=l_end,
            quote=citation.quote,
            status="exact",
            verified_line_start=l_start,
            verified_line_end=l_end,
            actual_snippet=exact_slice[:300],
        )

    win_start = max(1, l_start - shift_tolerance)
    win_end = min(total, l_end + shift_tolerance)
    window_slice = "\n".join(lines[win_start - 1 : win_end])
    if norm_quote in _norm(window_slice):
        return EvidenceCitation(
            file=rel,
            line_start=l_start,
            line_end=l_end,
            quote=citation.quote,
            status="shifted",
            verified_line_start=win_start,
            verified_line_end=win_end,
            actual_snippet=window_slice[:300],
        )

    return EvidenceCitation(
        file=rel,
        line_start=l_start,
        line_end=l_end,
        quote=citation.quote,
        status="unverified",
        actual_snippet=exact_slice[:300],
    )


def _safe_line_num(value: Any, default: int) -> int:
    try:
        return validate_int(value, "line", min_value=1)
    except ValidationError:
        return default


def _citation_verification_stats(
    citations: list[EvidenceCitation], *, strict_grounding: bool = False
) -> tuple[bool, float]:
    if not citations:
        return False, 0.0
    grounded = sum(1 for c in citations if c.status in {"exact", "shifted"})
    ratio = round(grounded / len(citations), 4)
    is_verified = (grounded == len(citations)) if strict_grounding else (grounded > 0)
    return is_verified, ratio


def apply_strict_grounding(findings: list[AuditFinding]) -> list[AuditFinding]:
    """Re-evaluate finding verification requiring grounding_ratio == 1.0 (all citations grounded)."""
    updated: list[AuditFinding] = []
    for finding in findings:
        is_verified, ratio = _citation_verification_stats(finding.evidence, strict_grounding=True)
        updated.append(replace(finding, verified=is_verified, grounding_ratio=ratio))
    updated.sort(key=lambda f: (not f.verified, SEVERITY_RANK.get(f.severity, 99), f.finding_id))
    return updated


def build_and_verify_findings(
    raw_findings: list[dict[str, Any]],
    repo_root: Path,
    *,
    shift_tolerance: int = 5,
    strict_grounding: bool = False,
) -> list[AuditFinding]:
    """Normalize LLM findings and verify every file:line citation against repo_root."""
    shift_tolerance = max(0, shift_tolerance)
    verified_list: list[AuditFinding] = []
    for idx, item in enumerate(raw_findings, start=1):
        sev = str(item.get("severity") or "medium").strip().lower()
        if sev not in SEVERITIES:
            sev = "medium"
        cat = str(item.get("category") or "invariant").strip().lower()
        if cat not in CATEGORIES:
            cat = "invariant"

        ev_raw = item.get("evidence")
        if isinstance(ev_raw, dict):
            ev_items: list[Any] = [ev_raw]
        elif isinstance(ev_raw, list):
            ev_items = ev_raw
        else:
            ev_items = []

        citations: list[EvidenceCitation] = []
        for ev in ev_items:
            if not isinstance(ev, dict):
                continue
            ls = _safe_line_num(ev.get("line_start"), 1)
            le = _safe_line_num(ev.get("line_end"), ls)
            raw_cit = EvidenceCitation(
                file=str(ev.get("file") or ""),
                line_start=ls,
                line_end=le,
                quote=str(ev.get("quote") or ""),
            )
            citations.append(verify_citation(repo_root, raw_cit, shift_tolerance=shift_tolerance))

        is_verified, ratio = _citation_verification_stats(
            citations, strict_grounding=strict_grounding
        )

        verified_list.append(
            AuditFinding(
                finding_id=str(item.get("id") or f"WA-{idx:03d}"),
                title=str(item.get("title") or "Untitled finding").strip() or "Untitled finding",
                severity=sev,
                category=cat,
                summary=str(item.get("summary") or "").strip(),
                recommendation=str(item.get("recommendation") or "").strip(),
                evidence=citations,
                verified=is_verified,
                grounding_ratio=ratio,
            )
        )

    verified_list.sort(
        key=lambda f: (not f.verified, SEVERITY_RANK.get(f.severity, 99), f.finding_id)
    )
    return verified_list


def summarize_findings(findings: list[AuditFinding]) -> dict[str, Any]:
    """Aggregate severity, category, and grounding statistics across all findings."""
    total = len(findings)
    verified_count = sum(1 for f in findings if f.verified)
    all_citations = [c for f in findings for c in f.evidence]
    grounded_citations = sum(1 for c in all_citations if c.status in {"exact", "shifted"})

    by_severity = {sev: 0 for sev in SEVERITIES}
    verified_by_severity = {sev: 0 for sev in SEVERITIES}
    by_category: dict[str, int] = {}

    for f in findings:
        if f.severity in by_severity:
            by_severity[f.severity] += 1
            if f.verified:
                verified_by_severity[f.severity] += 1
        by_category[f.category] = by_category.get(f.category, 0) + 1

    return {
        "total_findings": total,
        "verified_findings": verified_count,
        "unverified_findings": total - verified_count,
        "finding_verification_rate": round(verified_count / total, 4) if total else 1.0,
        "total_citations": len(all_citations),
        "grounded_citations": grounded_citations,
        "citation_grounding_rate": (
            round(grounded_citations / len(all_citations), 4) if all_citations else 1.0
        ),
        "by_severity": by_severity,
        "verified_by_severity": verified_by_severity,
        "by_category": by_category,
    }
