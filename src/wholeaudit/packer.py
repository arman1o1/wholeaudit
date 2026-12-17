"""Deterministic line-numbered whole-repository + git-history packer for 1M-4M context models."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

from wholeaudit.models import (
    PackedFile,
    PackedRepo,
    ValidationError,
    validate_finite_float,
    validate_int,
)

DEFAULT_CHARS_PER_TOKEN = 3.5

EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "target",
    ".next",
    ".tox",
    ".idea",
    ".vscode",
    "vendor",
}

EXCLUDED_FILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "composer.lock",
}

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".whl",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".bin",
    ".pyc",
    ".pyo",
    ".class",
    ".o",
    ".a",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".mp3",
    ".mp4",
    ".wav",
    ".sqlite",
    ".db",
    ".parquet",
    ".arrow",
}


def estimate_tokens(text: str, chars_per_token: float = DEFAULT_CHARS_PER_TOKEN) -> int:
    ratio = validate_finite_float(chars_per_token, "chars_per_token", min_value=0.1)
    if not text:
        return 0
    return max(1, int(round(len(text) / ratio)))


def _file_priority_tier(rel_path: str) -> tuple[int, str]:
    """Deterministic ordering: docs -> config -> source -> tests."""
    low = rel_path.lower()
    name = Path(rel_path).name.lower()
    if name.startswith("readme") or low.startswith("docs/") or low.endswith(".md"):
        return 0, "docs"
    if name in {
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "package.json",
        "cargo.toml",
        "go.mod",
        "dockerfile",
        "makefile",
    } or low.startswith(".github/"):
        return 1, "config"
    if "/test" in f"/{low}" or name.startswith("test_") or name.endswith("_test.py"):
        return 3, "tests"
    return 2, "source"


def _is_likely_text(path: Path, max_file_bytes: int) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return False
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size == 0 or size > max_file_bytes:
        return False
    try:
        with path.open("rb") as fh:
            sample = fh.read(4096)
    except OSError:
        return False
    return b"\x00" not in sample


def _is_within_root(root_norm: str, path: Path) -> bool:
    try:
        if path.is_symlink():
            return False
        if hasattr(os.path, "isjunction") and os.path.isjunction(path):
            return False
        resolved_norm = os.path.normcase(str(path.resolve()))
        return os.path.commonpath([root_norm, resolved_norm]) == root_norm
    except (OSError, ValueError):
        return False


def _collect_git_log(repo_root: Path, max_commits: int) -> str:
    if max_commits <= 0 or not (repo_root / ".git").exists():
        return ""
    try:
        proc = subprocess.run(
            ["git", "log", f"-n{max_commits}", "--stat", "--no-color"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _list_git_unignored_files(repo_root: Path) -> list[str] | None:
    """List tracked and non-ignored untracked files via git ls-files when inside a git repo."""
    git_entry = repo_root / ".git"
    if not (git_entry.is_file() or (git_entry / "HEAD").is_file()):
        return None
    try:
        proc = subprocess.run(
            [
                "git",
                "-c",
                "core.quotePath=false",
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    stdout = (
        proc.stdout.decode("utf-8", errors="replace")
        if isinstance(proc.stdout, bytes)
        else (proc.stdout or "")
    )
    paths: list[str] = []
    for raw_entry in stdout.split("\x00"):
        rel = raw_entry.replace("\\", "/")
        if rel:
            paths.append(rel)
    return sorted(set(paths))


def _discover_repo_files(
    root: Path,
    root_norm: str,
    *,
    respect_gitignore: bool,
) -> list[tuple[str, Path]]:
    """Collect candidate (rel_path, full_path) pairs honoring .gitignore when inside a git repo."""
    git_files = _list_git_unignored_files(root) if respect_gitignore else None
    discovered: list[tuple[str, Path]] = []
    if git_files is not None:
        for rel in git_files:
            rel_path = Path(rel)
            if any(
                part in EXCLUDED_DIRS or part.endswith(".egg-info") for part in rel_path.parts[:-1]
            ):
                continue
            fpath = root / rel_path
            if not fpath.exists() and not fpath.is_symlink():
                # Tracked file deleted in working tree; skip quietly.
                continue
            if fpath.is_dir() and not fpath.is_symlink():
                # Gitlink / submodule directory entry.
                continue
            discovered.append((rel, fpath))
        return discovered

    for cur_root, dirs, files in os.walk(root):
        cur_path = Path(cur_root)
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in EXCLUDED_DIRS
            and not d.endswith(".egg-info")
            and _is_within_root(root_norm, cur_path / d)
        )
        for fname in sorted(files):
            fpath = cur_path / fname
            rel = fpath.relative_to(root).as_posix()
            discovered.append((rel, fpath))
    return discovered


def pack_repository(
    repo_path: Path,
    *,
    max_tokens: int = 3_000_000,
    max_file_bytes: int = 512_000,
    git_log_commits: int = 25,
    chars_per_token: float = DEFAULT_CHARS_PER_TOKEN,
    respect_gitignore: bool = True,
) -> PackedRepo:
    """Pack a local repository into a deterministic, 1-indexed line-numbered snapshot."""
    max_tokens = validate_int(max_tokens, "max_tokens", min_value=1)
    max_file_bytes = validate_int(max_file_bytes, "max_file_bytes", min_value=1)
    git_log_commits = validate_int(git_log_commits, "git_log_commits", min_value=0)
    chars_per_token = validate_finite_float(chars_per_token, "chars_per_token", min_value=0.1)

    try:
        root = repo_path.resolve()
        exists = root.exists()
        is_dir = root.is_dir()
    except (OSError, ValueError) as exc:
        raise ValidationError(
            f"Repository path does not exist or is not a directory: {repo_path}"
        ) from exc
    if not exists or not is_dir:
        raise ValidationError(f"Repository path does not exist or is not a directory: {repo_path}")

    root_norm = os.path.normcase(str(root))
    candidates: list[tuple[int, str, str, Path]] = []
    skipped: list[str] = []

    for rel, fpath in _discover_repo_files(root, root_norm, respect_gitignore=respect_gitignore):
        fname = fpath.name
        if (
            fname in EXCLUDED_FILES
            or not _is_within_root(root_norm, fpath)
            or not _is_likely_text(fpath, max_file_bytes)
        ):
            skipped.append(rel)
            continue
        prio, tier = _file_priority_tier(rel)
        candidates.append((prio, rel, tier, fpath))

    candidates.sort(key=lambda item: (item[0], item[1]))

    git_log = _collect_git_log(root, git_log_commits)
    parts: list[str] = [
        f"=== REPOSITORY: {root.name} ===\n",
        "=== DIRECTORY TREE ===\n",
        "\n".join(rel for _, rel, _, _ in candidates) + "\n\n",
    ]
    if git_log:
        parts.append("=== RECENT GIT HISTORY ===\n" + git_log + "\n\n")

    running_tokens = estimate_tokens("".join(parts), chars_per_token)
    packed_files: list[PackedFile] = []

    for _, rel, tier, fpath in candidates:
        try:
            text = fpath.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            skipped.append(rel)
            continue

        lines = text.splitlines()
        numbered = "\n".join(f"{idx:04d} | {line}" for idx, line in enumerate(lines, start=1))
        block = f"=== FILE: {rel} ({len(lines)} lines) ===\n{numbered}\n\n"
        block_tokens = estimate_tokens(block, chars_per_token)

        if running_tokens + block_tokens > max_tokens:
            skipped.append(rel)
            continue

        parts.append(block)
        running_tokens += block_tokens
        packed_files.append(
            PackedFile(
                rel_path=rel,
                line_count=len(lines),
                char_count=len(text),
                estimated_tokens=block_tokens,
                tier=tier,
            )
        )

    rendered = "".join(parts)
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()[:24]
    return PackedRepo(
        repo_name=root.name,
        root_path=str(root),
        files=packed_files,
        skipped_files=sorted(skipped),
        git_log_included=bool(git_log),
        estimated_tokens=running_tokens,
        content_sha256=digest,
        rendered_text=rendered,
    )
