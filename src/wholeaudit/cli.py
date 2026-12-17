"""Command-line interface for wholeaudit."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from wholeaudit.client import DEFAULT_BASE_URL, DEFAULT_MODEL, OpenAICompatClient, run_audit
from wholeaudit.models import (
    SEVERITIES,
    SEVERITY_RANK,
    VALID_EFFORTS,
    AuditReport,
    PricingConfig,
    ValidationError,
    WholeAuditError,
    validate_finite_float,
    validate_int,
)
from wholeaudit.packer import pack_repository
from wholeaudit.report import (
    load_json_report,
    render_html_report,
    render_markdown_report,
    render_sarif,
    save_json_report,
)
from wholeaudit.verifier import (
    apply_strict_grounding,
    build_and_verify_findings,
    summarize_findings,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wholeaudit",
        description="Whole-repository + git-history cross-file auditor with local citation verification.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    pack_p = sub.add_parser("pack", help="Inspect token budget and file manifest for a repository.")
    pack_p.add_argument("repo_path", type=Path, help="Path to local repository")
    pack_p.add_argument("--max-tokens", type=int, default=3_000_000, help="Input token budget cap")
    pack_p.add_argument(
        "--git-commits",
        type=int,
        default=25,
        help="Number of git log commits to include (0 disables)",
    )
    pack_p.add_argument(
        "--no-gitignore",
        action="store_false",
        dest="respect_gitignore",
        default=True,
        help="Ignore .gitignore rules and pack all non-excluded files",
    )
    pack_p.add_argument(
        "--out-txt", type=Path, help="Optional file path to dump packed line-numbered snapshot"
    )

    aud_p = sub.add_parser(
        "audit", help="Run a whole-repository LLM audit and verify citations locally."
    )
    aud_p.add_argument("repo_path", type=Path, help="Path to local repository")
    aud_p.add_argument(
        "--model", default=DEFAULT_MODEL, help=f"Model ID (default: {DEFAULT_MODEL})"
    )
    aud_p.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"OpenAI-compatible base URL (default: {DEFAULT_BASE_URL})",
    )
    aud_p.add_argument(
        "--api-key-env",
        default="SUBQ_API_KEY",
        help="Env var holding API key (default: SUBQ_API_KEY)",
    )
    aud_p.add_argument(
        "--focus", default="all", help="Audit focus (e.g. all, security, doc_drift, invariant)"
    )
    aud_p.add_argument(
        "--max-input-tokens", type=int, default=3_000_000, help="Max input tokens packed from repo"
    )
    aud_p.add_argument(
        "--max-tokens",
        type=int,
        default=24576,
        help="Max completion tokens (default: 24576; leaves headroom for reasoning tokens)",
    )
    aud_p.add_argument("--git-commits", type=int, default=25, help="Recent git commits to include")
    aud_p.add_argument(
        "--reasoning-effort",
        default="low",
        choices=[*VALID_EFFORTS, "none"],
        help="Reasoning effort",
    )
    aud_p.add_argument("--timeout", type=float, default=300.0, help="HTTP timeout in seconds")
    aud_p.add_argument(
        "--no-gitignore",
        action="store_false",
        dest="respect_gitignore",
        default=True,
        help="Ignore .gitignore rules and pack all non-excluded files",
    )
    aud_p.add_argument(
        "--shift-tolerance", type=int, default=5, help="Line shift tolerance for quote verification"
    )
    aud_p.add_argument(
        "--strict-grounding",
        action="store_true",
        help="Require all citations on a finding to verify (grounding_ratio == 1.0)",
    )
    aud_p.add_argument(
        "--verified-only",
        action="store_true",
        help="Exclude unverified findings from rendered outputs",
    )
    aud_p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default=None,
        help="Exit code 2 if any verified finding >= severity",
    )
    cassette_grp = aud_p.add_mutually_exclusive_group()
    cassette_grp.add_argument(
        "--record-cassette", type=Path, help="Record sanitized JSONL replay cassette"
    )
    cassette_grp.add_argument(
        "--replay-cassette", type=Path, help="Replay offline JSONL cassette without API calls"
    )
    aud_p.add_argument("--out-json", type=Path, help="Write JSON report")
    aud_p.add_argument("--out-md", type=Path, help="Write Markdown report")
    aud_p.add_argument("--out-html", type=Path, help="Write HTML dashboard")
    aud_p.add_argument("--out-sarif", type=Path, help="Write SARIF 2.1.0 file")

    ver_p = sub.add_parser(
        "verify", help="Re-verify an existing audit JSON report against a local repo."
    )
    ver_p.add_argument("report_json", type=Path, help="Path to wholeaudit JSON report")
    ver_p.add_argument("repo_path", type=Path, help="Path to local repository")
    ver_p.add_argument("--shift-tolerance", type=int, default=5, help="Line shift tolerance")
    ver_p.add_argument(
        "--strict-grounding",
        action="store_true",
        help="Require all citations on a finding to verify (grounding_ratio == 1.0)",
    )
    ver_p.add_argument("--out-json", type=Path, help="Write updated JSON report")
    ver_p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default=None,
        help="Exit code 2 if any verified finding >= severity",
    )

    rep_p = sub.add_parser(
        "report", help="Re-render Markdown, HTML, or SARIF from an existing JSON report."
    )
    rep_p.add_argument("report_json", type=Path, help="Path to wholeaudit JSON report")
    rep_p.add_argument(
        "--verified-only", action="store_true", help="Only include verified findings"
    )
    rep_p.add_argument(
        "--strict-grounding",
        action="store_true",
        help="Require grounding_ratio == 1.0 (all citations grounded) when evaluating verified findings",
    )
    rep_p.add_argument("--out-md", type=Path, help="Write Markdown report")
    rep_p.add_argument("--out-html", type=Path, help="Write HTML report")
    rep_p.add_argument("--out-sarif", type=Path, help="Write SARIF 2.1.0 report")
    rep_p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default=None,
        help="Exit code 2 if any verified finding >= severity",
    )

    return parser


def _write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _check_fail_on(report: AuditReport, fail_on: str | None) -> int:
    if fail_on:
        threshold = SEVERITY_RANK[fail_on]
        tripped = [
            f
            for f in report.findings
            if f.verified and SEVERITY_RANK.get(f.severity, 99) <= threshold
        ]
        if tripped:
            return 2
    return 0


def _write_outputs(
    report: AuditReport,
    *,
    out_json: Path | None = None,
    out_md: Path | None = None,
    out_html: Path | None = None,
    out_sarif: Path | None = None,
    verified_only: bool = False,
) -> None:
    if out_json:
        save_json_report(report, out_json)
    if out_md:
        _write_lf(out_md, render_markdown_report(report, verified_only=verified_only))
    if out_html:
        _write_lf(out_html, render_html_report(report, verified_only=verified_only))
    if out_sarif:
        _write_lf(
            out_sarif,
            json.dumps(render_sarif(report, verified_only=verified_only), indent=2, allow_nan=False)
            + "\n",
        )


def _cmd_pack(args: argparse.Namespace) -> int:
    max_tokens = validate_int(args.max_tokens, "--max-tokens", min_value=1_000)
    git_commits = validate_int(args.git_commits, "--git-commits", min_value=0)
    packed = pack_repository(
        args.repo_path,
        max_tokens=max_tokens,
        git_log_commits=git_commits,
        respect_gitignore=args.respect_gitignore,
    )
    if args.out_txt:
        _write_lf(args.out_txt, packed.rendered_text)
    print(
        f"Packed repository '{packed.repo_name}': {len(packed.files)} files "
        f"({len(packed.skipped_files)} skipped), est. {packed.estimated_tokens:,} tokens, "
        f"git_log={packed.git_log_included}, sha256={packed.content_sha256}"
    )
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    timeout = validate_finite_float(args.timeout, "--timeout", min_value=1.0, max_value=3600.0)
    max_tokens = validate_int(args.max_tokens, "--max-tokens", min_value=64)
    max_input_tokens = validate_int(args.max_input_tokens, "--max-input-tokens", min_value=1_000)
    git_commits = validate_int(args.git_commits, "--git-commits", min_value=0)
    shift_tolerance = validate_int(args.shift_tolerance, "--shift-tolerance", min_value=0)

    packed = pack_repository(
        args.repo_path,
        max_tokens=max_input_tokens,
        git_log_commits=git_commits,
        respect_gitignore=args.respect_gitignore,
    )
    effort = None if args.reasoning_effort == "none" else args.reasoning_effort

    client: OpenAICompatClient | None = None
    if args.replay_cassette:
        try:
            is_file = args.replay_cassette.is_file()
        except OSError as exc:
            raise ValidationError(f"Invalid replay cassette path: {args.replay_cassette}") from exc
        if not is_file:
            raise ValidationError(f"Replay cassette file does not exist: {args.replay_cassette}")
    else:
        api_key = os.environ.get(args.api_key_env, "").strip()
        if not api_key:
            raise ValidationError(
                f"Environment variable {args.api_key_env!r} is not set. "
                "Export your API key or pass --replay-cassette."
            )
        client = OpenAICompatClient(
            base_url=args.base_url,
            api_key=api_key,
            timeout_s=timeout,
        )

    report = run_audit(
        packed,
        model=args.model,
        base_url=args.base_url,
        client=client,
        pricing=PricingConfig(),
        reasoning_effort=effort,
        max_tokens=max_tokens,
        focus=args.focus,
        shift_tolerance=shift_tolerance,
        strict_grounding=args.strict_grounding,
        record_cassette=args.record_cassette,
        replay_cassette=args.replay_cassette,
    )

    _write_outputs(
        report,
        out_json=args.out_json,
        out_md=args.out_md,
        out_html=args.out_html,
        out_sarif=args.out_sarif,
        verified_only=args.verified_only,
    )
    print(render_markdown_report(report, verified_only=args.verified_only))
    return _check_fail_on(report, args.fail_on)


def _cmd_verify(args: argparse.Namespace) -> int:
    shift_tolerance = validate_int(args.shift_tolerance, "--shift-tolerance", min_value=0)
    try:
        repo_root = args.repo_path.resolve()
        is_dir = repo_root.is_dir()
    except (OSError, ValueError) as exc:
        raise ValidationError(f"Invalid repository path: {args.repo_path}") from exc
    if not is_dir:
        raise ValidationError(
            f"Repository path does not exist or is not a directory: {args.repo_path}"
        )

    report = load_json_report(args.report_json)
    raw_findings = [
        {
            "id": f.finding_id,
            "title": f.title,
            "severity": f.severity,
            "category": f.category,
            "summary": f.summary,
            "recommendation": f.recommendation,
            "evidence": [
                {
                    "file": e.file,
                    "line_start": e.line_start,
                    "line_end": e.line_end,
                    "quote": e.quote,
                }
                for e in f.evidence
            ],
        }
        for f in report.findings
    ]
    reverified = build_and_verify_findings(
        raw_findings,
        repo_root,
        shift_tolerance=shift_tolerance,
        strict_grounding=args.strict_grounding,
    )
    updated = replace(report, findings=reverified, summary=summarize_findings(reverified))
    if args.out_json:
        save_json_report(updated, args.out_json)
    print(render_markdown_report(updated))
    return _check_fail_on(updated, args.fail_on)


def _cmd_report(args: argparse.Namespace) -> int:
    report = load_json_report(args.report_json)
    if args.strict_grounding:
        strict_findings = apply_strict_grounding(report.findings)
        report = replace(
            report, findings=strict_findings, summary=summarize_findings(strict_findings)
        )
    _write_outputs(
        report,
        out_md=args.out_md,
        out_html=args.out_html,
        out_sarif=args.out_sarif,
        verified_only=args.verified_only,
    )
    if not any((args.out_md, args.out_html, args.out_sarif)):
        print(render_markdown_report(report, verified_only=args.verified_only))
    return _check_fail_on(report, args.fail_on)


def _reconfigure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(encoding="utf-8", errors="replace")


def main(argv: Sequence[str] | None = None) -> int:
    _reconfigure_stdio()
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            return _cmd_pack(args)
        if args.command == "audit":
            return _cmd_audit(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "report":
            return _cmd_report(args)
        raise ValidationError(f"Unknown command: {args.command}")
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull, sys.stdout.fileno())
            finally:
                os.close(devnull)
        except (OSError, ValueError, AttributeError):
            pass
        return 0
    except ValidationError as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 1
    except (WholeAuditError, OSError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
