from pathlib import Path

import server


def test_readme_uses_actual_tool_count():
    readme = Path("README.md").read_text(encoding="utf-8")

    assert len(server.TOOLS) == 17
    assert "— 17 tools |" in readme
    assert "MCP_Tools-17-" in readme
    assert "20 tools" not in readme


def test_readme_avoids_unproven_integrity_claims():
    readme = Path("README.md").read_text(encoding="utf-8")

    assert "tamper-evident" not in readme
    assert "1000+ writes/second" not in readme
    assert "cryptographically-signed audit log" not in readme


def test_readme_states_security_boundaries():
    readme = Path("README.md").read_text(encoding="utf-8")

    assert "the calling system must enforce them" in readme
    assert "No regulatory certification" in readme
