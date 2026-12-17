"""Unit tests for cassette replay, SARIF/Markdown/HTML renderers, and CLI."""

from __future__ import annotations

import http.client
import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from wholeaudit.cli import main
from wholeaudit.client import (
    CassetteStore,
    OpenAICompatClient,
    RawAuditResponse,
    audit_fingerprint,
)
from wholeaudit.models import AuditReport, ValidationError, WholeAuditError
from wholeaudit.packer import pack_repository
from wholeaudit.report import (
    load_json_report,
    render_html_report,
    render_sarif,
    save_json_report,
)


def test_cli_pack_audit_replay_verify_and_sarif(tmp_path: Path) -> None:
    repo = tmp_path / "mini"
    repo.mkdir()
    (repo / "README.md").write_text("# Mini\nPort is 8080.\n", encoding="utf-8")
    (repo / "app.py").write_text("PORT = 9000\n", encoding="utf-8")

    # 1. Pack CLI
    assert main(["pack", str(repo), "--git-commits", "0"]) == 0

    # 2. Record deterministic cassette
    packed = pack_repository(repo, git_log_commits=0)
    fp = audit_fingerprint(packed.content_sha256, "subq-savant-1.4", "low", "all")
    cassette = tmp_path / "audit.jsonl"
    payload = {
        "findings": [
            {
                "id": "WA-001",
                "title": "Port mismatch between README and app.py",
                "severity": "high",
                "category": "doc_drift",
                "summary": "README lists port 8080 while app.py binds 9000.",
                "recommendation": "Update README.md or app.py to use the same default port.",
                "evidence": [
                    {"file": "README.md", "line_start": 2, "line_end": 2, "quote": "Port is 8080."},
                    {"file": "app.py", "line_start": 1, "line_end": 1, "quote": "PORT = 9000"},
                ],
            }
        ]
    }
    CassetteStore(cassette).record(
        fp,
        "mini",
        RawAuditResponse(json.dumps(payload), 1500, 0, 220, 40, 1.2, 1.8),
    )

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
    out_html = tmp_path / "out.html"
    out_sarif = tmp_path / "out.sarif"

    # 3. Audit with replay + fail-on high triggers exit code 2
    rc = main(
        [
            "audit",
            str(repo),
            "--git-commits",
            "0",
            "--replay-cassette",
            str(cassette),
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
            "--out-html",
            str(out_html),
            "--out-sarif",
            str(out_sarif),
            "--fail-on",
            "high",
        ]
    )
    assert rc == 2
    assert out_json.exists() and out_md.exists() and out_html.exists() and out_sarif.exists()

    loaded = load_json_report(out_json)
    assert loaded.summary["verified_findings"] == 1
    sarif = render_sarif(loaded)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert "<!DOCTYPE html>" in render_html_report(loaded)

    # 4. Re-verify after fixing app.py -> citation becomes unverified
    (repo / "app.py").write_text("PORT = 8080\n", encoding="utf-8")
    out_json2 = tmp_path / "reverified.json"
    assert main(["verify", str(out_json), str(repo), "--out-json", str(out_json2)]) == 0
    updated = load_json_report(out_json2)
    assert updated.findings[0].grounding_ratio == 0.5


def test_report_validation_sarif_and_html_xss(tmp_path: Path) -> None:
    raw = {
        "schema_version": "1.0",
        "repo_name": "<script>alert(1)</script>",
        "model": "subq-savant-1.4",
        "base_url": "https://api.subq.ai/v1",
        "reasoning_effort": "low",
        "created_at": "2026-12-17T00:00:00+00:00",
        "files_packed": 1,
        "files_skipped": 0,
        "git_log_included": False,
        "repo_sha256": "abc123",
        "usage": {
            "prompt_tokens": 10,
            "cached_tokens": 0,
            "completion_tokens": 5,
            "reasoning_tokens": 0,
            "ttft_s": 0.1,
            "total_latency_s": 0.2,
            "estimated_cost_usd": 0.0001,
        },
        "summary": {
            "total_findings": 1,
            "verified_findings": 0,
            "citation_grounding_rate": 0.0,
        },
        "findings": [
            {
                "finding_id": "WA-001",
                "title": "Unverified Windows path",
                "severity": "medium",
                "category": "security",
                "summary": "Check path normalization",
                "recommendation": "Normalize slashes",
                "verified": False,
                "grounding_ratio": 0.0,
                "evidence": [
                    {
                        "file": ".\\src\\app.py",
                        "line_start": 0,
                        "line_end": 0,
                        "quote": "x = 1",
                        "status": "unverified",
                    }
                ],
            }
        ],
    }
    report = AuditReport.from_dict(raw)
    out = tmp_path / "rep.json"
    save_json_report(report, out)
    raw_bytes = out.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" not in raw_bytes

    # BOM-prefixed JSON loads cleanly
    bom_out = tmp_path / "bom.json"
    bom_out.write_bytes(b"\xef\xbb\xbf" + raw_bytes)
    assert load_json_report(bom_out).repo_name == "<script>alert(1)</script>"

    # NaN in JSON is rejected
    nan_out = tmp_path / "nan.json"
    nan_out.write_text(raw_bytes.decode("utf-8").replace("0.1,", "NaN,"), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_json_report(nan_out)

    # Malformed summary/usage/bools are rejected
    bad_summary = dict(raw, summary={"verified_findings": "<script>alert(2)</script>"})
    with pytest.raises(ValidationError):
        AuditReport.from_dict(bad_summary)
    bad_usage = dict(raw, usage=["not-a-dict"])
    with pytest.raises(ValidationError):
        AuditReport.from_dict(bad_usage)

    html_out = render_html_report(report)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out

    sarif = render_sarif(report, verified_only=False)
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/app.py"
    assert loc["region"]["startLine"] == 1 and loc["region"]["endLine"] == 1


class _FakeResponse:
    def __init__(self, lines: list[bytes]) -> None:
        self._lines = lines

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def __iter__(self) -> Any:
        return iter(self._lines)

    def read(self) -> bytes:
        return b"".join(self._lines)


def test_openai_compat_client_and_cassette_edge_cases(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with pytest.raises(ValidationError):
        OpenAICompatClient(base_url="file:///etc/passwd")
    with pytest.raises(ValidationError):
        OpenAICompatClient(timeout_s=float("nan"))

    secret = "sk-secret-value-123"
    client = OpenAICompatClient(
        base_url="https://user:pass@api.example.com/v1?token=secret",
        api_key=secret,
        timeout_s=10.0,
        max_retries=1,
    )

    seen_bodies: list[dict[str, Any]] = []
    sse_lines = [
        b"data: null\n",
        b"data: {bad-json\n",
        b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n',
        b'data: {"choices":[{"delta":{"content":[{"type":"text","text":"{\\"findings\\":"}]}}]}\n',
        b'data: {"choices":[{"delta":{"content":" []}"}}]}\n',
        b'data: {"choices":[{"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":12,"prompt_tokens_details":{"cached_tokens":90},"completion_tokens_details":{"reasoning_tokens":5}}}\n',
        b"data: [DONE]\n",
    ]

    def fake_urlopen(req: Any, timeout: float = 0) -> _FakeResponse:
        seen_bodies.append(json.loads(req.data.decode("utf-8")))
        return _FakeResponse(sse_lines)

    monkeypatch.setattr("wholeaudit.client.urllib.request.urlopen", fake_urlopen)
    resp = client.complete(model="subq-savant-1.4", system_prompt="sys", user_prompt="usr")
    assert resp.content == '{"findings": []}'
    assert resp.prompt_tokens == 100 and resp.cached_tokens == 90 and resp.reasoning_tokens == 5
    assert "temperature" not in seen_bodies[0]
    assert seen_bodies[0]["max_tokens"] == 24576
    assert seen_bodies[0]["stream_options"] == {"include_usage": True}

    # Reasoning-only truncation raises WholeAuditError
    trunc_lines = [
        b'data: {"choices":[{"delta":{"role":"assistant"},"finish_reason":"length"}]}\n',
        b"data: [DONE]\n",
    ]
    monkeypatch.setattr(
        "wholeaudit.client.urllib.request.urlopen",
        lambda req, timeout=0: _FakeResponse(trunc_lines),
    )
    with pytest.raises(WholeAuditError, match="finish_reason='length'"):
        client.complete(model="subq-savant-1.4", system_prompt="s", user_prompt="u")

    # API key and URL credentials are scrubbed from HTTP errors
    def raise_http_error(req: Any, timeout: float = 0) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            401,
            "Unauthorized",
            {},  # type: ignore[arg-type]
            io.BytesIO(f"Invalid key {secret}".encode()),
        )

    monkeypatch.setattr("wholeaudit.client.urllib.request.urlopen", raise_http_error)
    with pytest.raises(WholeAuditError) as exc_info:
        client.complete(model="subq-savant-1.4", system_prompt="s", user_prompt="u")
    err_str = str(exc_info.value)
    assert secret not in err_str
    assert "user:pass" not in err_str
    assert "token=secret" not in err_str
    assert "[REDACTED]" in err_str

    # IncompleteRead is caught and wrapped cleanly
    monkeypatch.setattr("wholeaudit.client.time.sleep", lambda _: None)

    def raise_incomplete(req: Any, timeout: float = 0) -> Any:
        raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr("wholeaudit.client.urllib.request.urlopen", raise_incomplete)
    with pytest.raises(WholeAuditError, match="Network error"):
        client.complete(model="subq-savant-1.4", system_prompt="s", user_prompt="u")

    # CassetteStore rejects NaN and non-object lines
    bad_cassette = tmp_path / "bad.jsonl"
    bad_cassette.write_text('{"fingerprint": "fp", "ttft_s": NaN}\n', encoding="utf-8")
    with pytest.raises(ValidationError):
        CassetteStore(bad_cassette)


def test_cli_validation_errors_and_broken_pipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "mini"
    repo.mkdir()
    (repo / "README.md").write_text("# Mini – Unicode ✓ →\n", encoding="utf-8")

    assert main(["pack", str(repo), "--git-commits", "-1"]) == 1
    assert main(["audit", str(repo), "--timeout", "nan"]) == 1
    assert main(["audit", str(repo), "--replay-cassette", str(tmp_path / "missing.jsonl")]) == 1
    assert main(["verify", str(tmp_path / "missing.json"), str(tmp_path / "missing_repo")]) == 1

    rep_path = Path(__file__).resolve().parents[1] / "examples/httpx-audit/report.json"
    assert main(["report", str(rep_path), "--fail-on", "medium"]) == 2
    assert main(["report", str(rep_path), "--fail-on", "high"]) == 0

    with pytest.raises(SystemExit):
        main(
            [
                "audit",
                str(repo),
                "--record-cassette",
                str(tmp_path / "a.jsonl"),
                "--replay-cassette",
                str(tmp_path / "b.jsonl"),
            ]
        )

    def raise_broken_pipe(*args: object, **kwargs: object) -> None:
        raise BrokenPipeError()

    monkeypatch.setattr("builtins.print", raise_broken_pipe)
    assert main(["pack", str(repo), "--git-commits", "0"]) == 0
