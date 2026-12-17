"""Unit tests for repository packing and local file:line citation verification."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from wholeaudit.models import (
    EvidenceCitation,
    PricingConfig,
    ValidationError,
    WholeAuditError,
    validate_finite_float,
    validate_int,
)
from wholeaudit.packer import _collect_git_log, pack_repository
from wholeaudit.verifier import (
    apply_strict_grounding,
    build_and_verify_findings,
    extract_findings_json,
    summarize_findings,
    verify_citation,
)


def _make_sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "demo_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "README.md").write_text("# Demo\nDefault timeout is 30 seconds.\n", encoding="utf-8")
    (repo / "src" / "config.py").write_text(
        "DEFAULT_TIMEOUT = 5\nMAX_RETRIES = 3\n",
        encoding="utf-8",
    )
    (repo / "src" / "binary.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
    return repo


def test_pack_repository_priority_and_binary_skip(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    packed = pack_repository(repo, git_log_commits=0)
    paths = [f.rel_path for f in packed.files]
    assert paths[0] == "README.md"
    assert "src/config.py" in paths
    assert "src/binary.png" in packed.skipped_files
    assert "0001 | DEFAULT_TIMEOUT = 5" in packed.rendered_text


def test_verify_citation_exact_shifted_and_unverified(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)

    exact = verify_citation(repo, EvidenceCitation("src/config.py", 1, 1, "DEFAULT_TIMEOUT = 5"))
    assert exact.status == "exact"

    shifted = verify_citation(
        repo, EvidenceCitation("src/config.py", 2, 2, "DEFAULT_TIMEOUT = 5"), shift_tolerance=2
    )
    assert shifted.status == "shifted"

    hallucinated = verify_citation(
        repo, EvidenceCitation("src/config.py", 1, 2, "NON_EXISTENT_SYMBOL = 999")
    )
    assert hallucinated.status == "unverified"

    missing = verify_citation(repo, EvidenceCitation("src/ghost.py", 1, 1, "x = 1"))
    assert missing.status == "missing_file"

    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    traversal = verify_citation(repo, EvidenceCitation("../outside.txt", 1, 1, "secret"))
    assert traversal.status == "missing_file"


def test_build_and_verify_findings_and_summary(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    raw = extract_findings_json(
        """```json
        {"findings": [
          {
            "id": "WA-001",
            "title": "README timeout contradicts code",
            "severity": "high",
            "category": "doc_drift",
            "summary": "README says 30s but code sets 5s.",
            "recommendation": "Align README and DEFAULT_TIMEOUT.",
            "evidence": [
              {"file": "README.md", "line_start": 2, "line_end": 2, "quote": "Default timeout is 30 seconds."},
              {"file": "src/config.py", "line_start": 1, "line_end": 1, "quote": "DEFAULT_TIMEOUT = 5"}
            ]
          },
          {
            "id": "WA-002",
            "title": "Hallucinated bug",
            "severity": "critical",
            "category": "security",
            "summary": "Fake issue.",
            "recommendation": "Ignore.",
            "evidence": [
              {"file": "src/fake.py", "line_start": 10, "line_end": 12, "quote": "bad_call()"}
            ]
          }
        ]}
        ```"""
    )
    verified = build_and_verify_findings(raw, repo)
    assert len(verified) == 2
    assert verified[0].finding_id == "WA-001"
    assert verified[0].verified is True
    assert verified[0].grounding_ratio == 1.0
    assert verified[1].finding_id == "WA-002"
    assert verified[1].verified is False

    summary = summarize_findings(verified)
    assert summary["verified_findings"] == 1
    assert summary["unverified_findings"] == 1
    assert summary["verified_by_severity"]["high"] == 1


def test_validate_finite_float() -> None:
    with pytest.raises(ValidationError):
        validate_finite_float(float("nan"), "timeout")
    with pytest.raises(ValidationError):
        validate_finite_float(float("inf"), "timeout")
    with pytest.raises(ValidationError):
        validate_finite_float(True, "timeout")
    with pytest.raises(ValidationError):
        validate_finite_float(-1, "timeout", min_value=0.0)
    with pytest.raises(ValidationError):
        validate_finite_float(11, "timeout", max_value=10.0)

    assert validate_int("42", "tokens", min_value=0) == 42
    for bad_int in (True, False, None, 1.5, float("nan"), "abc", -1):
        with pytest.raises(ValidationError):
            validate_int(bad_int, "tokens", min_value=0)

    pricing = PricingConfig(input_per_1m="0.2", cached_input_per_1m="0.02", output_per_1m="0.8")
    assert pricing.estimate_cost(1_000_000, 500_000, 100_000) == 0.19
    with pytest.raises(ValidationError):
        pricing.estimate_cost(True, 0, 0)  # type: ignore[arg-type]


def test_pack_repository_edge_cases_and_git_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValidationError):
        pack_repository(tmp_path / "does_not_exist")
    with pytest.raises(ValidationError):
        pack_repository(Path("bad\x00path"))

    repo = _make_sample_repo(tmp_path)
    (repo / "src" / "empty.py").write_text("", encoding="utf-8")
    (repo / "src" / "nul_bytes.txt").write_bytes(b"abc\x00def")
    (repo / "src" / "bom.py").write_bytes("\ufeffX = 1\n".encode())

    with pytest.raises(ValidationError):
        pack_repository(repo, chars_per_token=0)
    with pytest.raises(ValidationError):
        pack_repository(repo, max_tokens=0)

    packed = pack_repository(repo, git_log_commits=0)
    assert "src/empty.py" in packed.skipped_files
    assert "src/nul_bytes.txt" in packed.skipped_files
    assert "0001 | X = 1" in packed.rendered_text

    # Budget truncation skips remaining files cleanly
    tiny = pack_repository(repo, max_tokens=40, git_log_commits=0)
    assert len(tiny.files) < len(packed.files)

    # Git log subprocess uses explicit UTF-8 decoding with replacement
    (repo / ".git").mkdir()
    captured_kwargs: dict[str, object] = {}

    def fake_run(*args: object, **kwargs: object) -> MagicMock:
        captured_kwargs.update(kwargs)
        res = MagicMock()
        res.returncode = 0
        res.stdout = "commit abc – fix utf8 café"
        return res

    monkeypatch.setattr("wholeaudit.packer.subprocess.run", fake_run)
    log = _collect_git_log(repo, 5)
    assert "fix utf8" in log
    assert captured_kwargs.get("encoding") == "utf-8"
    assert captured_kwargs.get("errors") == "replace"

    # Symlink outside repo_root is skipped
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET\n", encoding="utf-8")
    link_path = repo / "src" / "leak.py"
    try:
        link_path.symlink_to(outside)
    except OSError:
        monkeypatch.setattr(Path, "is_symlink", lambda self: self.name == "bom.py")
        packed_link = pack_repository(repo, git_log_commits=0)
        assert "src/bom.py" in packed_link.skipped_files
    else:
        packed_link = pack_repository(repo, git_log_commits=0)
        assert "src/leak.py" in packed_link.skipped_files
        assert "TOP_SECRET" not in packed_link.rendered_text


def test_extract_findings_json_and_verify_edge_cases(tmp_path: Path) -> None:
    nested_fences = """Preamble
```json
{
  "findings": [
    {
      "id": "WA-010",
      "title": "Code fence in quote",
      "severity": "low",
      "category": "doc_drift",
      "summary": "Example ```python inside string.",
      "recommendation": "Keep intact.",
      "evidence": []
    }
  ]
}
```
Trailing note"""
    parsed = extract_findings_json(nested_fences)
    assert len(parsed) == 1 and parsed[0]["id"] == "WA-010"

    raw_array = 'Response:\n[{"id": "WA-011", "title": "Array item"}]'
    assert extract_findings_json(raw_array)[0]["id"] == "WA-011"
    assert extract_findings_json('{"findings": [{"id": "x", "x": NaN}]}') == []

    repo = _make_sample_repo(tmp_path)
    (repo / "empty.py").write_text("", encoding="utf-8")
    (repo / "bom.py").write_bytes("\ufeffVALUE = 42\n".encode())

    assert verify_citation(repo, EvidenceCitation("bom.py", 1, 1, "VALUE = 42")).status == "exact"
    assert (
        verify_citation(repo, EvidenceCitation(".\\src\\config.py", 1, 1, "")).status == "path_only"
    )
    oor = verify_citation(repo, EvidenceCitation("empty.py", 0, 0, "x"))
    assert oor.status == "out_of_range" and oor.line_start == 1 and oor.line_end == 1

    for bad_path in ("", "bad\x00.py", "D:outside.txt", "src/<bad>.py", "/etc/passwd"):
        assert verify_citation(repo, EvidenceCitation(bad_path, 1, 1, "x")).status == "missing_file"

    built = build_and_verify_findings(
        [
            {
                "id": None,
                "title": None,
                "severity": "UNKNOWN",
                "category": None,
                "summary": None,
                "recommendation": None,
                "evidence": [
                    {
                        "file": "bom.py",
                        "line_start": 1,
                        "line_end": "bad",
                        "quote": "VALUE = 42",
                    }
                ],
            }
        ],
        repo,
    )
    assert built[0].finding_id == "WA-001"
    assert built[0].title == "Untitled finding"
    assert built[0].verified is True
    assert built[0].evidence[0].line_start == 1 and built[0].evidence[0].line_end == 1


def test_pack_repository_respects_gitignore(tmp_path: Path) -> None:
    repo = tmp_path / "git_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "ignored_dir").mkdir()
    (repo / ".gitignore").write_text("*.log\nsecret.env\nignored_dir/\n", encoding="utf-8")
    (repo / "README.md").write_text("# Git Repo\n", encoding="utf-8")
    (repo / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "src" / "deleted.py").write_text("OLD = 1\n", encoding="utf-8")
    (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")

    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "Initial",
        ],
        cwd=str(repo),
        check=True,
        capture_output=True,
    )

    # Simulate unstaged deletion of a tracked file plus ignored and unignored untracked files
    (repo / "src" / "deleted.py").unlink()
    (repo / "debug.log").write_text("trace line\n", encoding="utf-8")
    (repo / "secret.env").write_text("API_KEY=123\n", encoding="utf-8")
    (repo / "ignored_dir" / "gen.py").write_text("GEN = True\n", encoding="utf-8")
    (repo / "src" / "untracked_keep.py").write_text("KEEP = True\n", encoding="utf-8")

    packed = pack_repository(repo, git_log_commits=5)
    packed_paths = {f.rel_path for f in packed.files}
    assert {"README.md", "src/app.py", "src/untracked_keep.py", ".gitignore"} <= packed_paths
    assert "debug.log" not in packed_paths
    assert "secret.env" not in packed_paths
    assert "ignored_dir/gen.py" not in packed_paths
    assert "src/deleted.py" not in packed_paths
    assert "uv.lock" in packed.skipped_files
    assert "debug.log" not in packed.skipped_files

    unfiltered = pack_repository(repo, git_log_commits=0, respect_gitignore=False)
    unfiltered_paths = {f.rel_path for f in unfiltered.files}
    assert {"debug.log", "secret.env", "ignored_dir/gen.py"} <= unfiltered_paths


def test_strict_grounding_and_strict_json_extraction(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    raw_findings = [
        {
            "id": "WA-001",
            "title": "Partially grounded finding",
            "severity": "high",
            "category": "doc_drift",
            "summary": "One citation exists, one is hallucinated.",
            "recommendation": "Fix the mismatch.",
            "evidence": [
                {
                    "file": "src/config.py",
                    "line_start": 1,
                    "line_end": 1,
                    "quote": "DEFAULT_TIMEOUT = 5",
                },
                {"file": "src/missing.py", "line_start": 1, "line_end": 1, "quote": "NOPE = 1"},
            ],
        }
    ]

    lenient = build_and_verify_findings(raw_findings, repo, strict_grounding=False)
    assert lenient[0].grounding_ratio == 0.5
    assert lenient[0].verified is True

    strict = build_and_verify_findings(raw_findings, repo, strict_grounding=True)
    assert strict[0].grounding_ratio == 0.5
    assert strict[0].verified is False

    tightened = apply_strict_grounding(lenient)
    assert tightened[0].verified is False
    assert tightened[0].grounding_ratio == 0.5

    assert extract_findings_json('{"findings": []}', strict=True) == []
    assert extract_findings_json("[]", strict=True) == []

    for bad_payload in (
        "",
        "   \n  ",
        "No JSON here, sorry.",
        '{"findings": [{"id": "WA-001"',
        '{"error": "rate limit"}',
        '{"findings": "none"}',
        '{"findings": ["not-an-object"]}',
        '{"findings": [{"id": "x", "x": NaN}]}',
    ):
        assert extract_findings_json(bad_payload) == []
        with pytest.raises(WholeAuditError):
            extract_findings_json(bad_payload, strict=True)
