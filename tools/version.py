"""Single version and exit-status contract for Python diagnostics."""
TOOL_VERSION = "0.3.0"
KNOWLEDGE_BASE_VERSION = TOOL_VERSION
SCHEMA_VERSION = 1
VERDICTS = frozenset({
    "clean", "answer_mismatch", "cdn_variation", "local_override",
    "fake_ip_suspected", "resolver_error", "suspected_pollution",
    "blocked_after_dns", "insufficient_evidence",
})


def exit_code(verdict: str) -> int:
    return 0 if verdict == "clean" else 4 if verdict == "insufficient_evidence" else 1
