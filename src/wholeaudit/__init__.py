"""wholeaudit: Whole-repository cross-file auditor with local citation verification."""

from wholeaudit.client import CassetteStore, OpenAICompatClient, run_audit
from wholeaudit.models import (
    VERSION,
    AuditFinding,
    AuditReport,
    AuditUsage,
    EvidenceCitation,
    PackedFile,
    PackedRepo,
    PricingConfig,
    ValidationError,
    WholeAuditError,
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
    extract_findings_json,
    summarize_findings,
    verify_citation,
)

__version__ = VERSION

__all__ = [
    "__version__",
    "AuditFinding",
    "AuditReport",
    "AuditUsage",
    "CassetteStore",
    "EvidenceCitation",
    "OpenAICompatClient",
    "PackedFile",
    "PackedRepo",
    "PricingConfig",
    "ValidationError",
    "WholeAuditError",
    "apply_strict_grounding",
    "build_and_verify_findings",
    "extract_findings_json",
    "load_json_report",
    "pack_repository",
    "render_html_report",
    "render_markdown_report",
    "render_sarif",
    "run_audit",
    "save_json_report",
    "summarize_findings",
    "verify_citation",
]
