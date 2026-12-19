"""A tagged release must not ship candidate state to PyPI or npm.

v0.14.0 did: its README told the PyPI page "Unreleased v0.14.0 candidate ...
Do not install ... v0.13.0 is published", and a registry page cannot be
edited once uploaded. The everyday checks allow that state on purpose, since a
release-candidate branch carries it; ``--release`` refuses it.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

MODULE = Path(__file__).resolve().parent.parent / "scripts" / "check_versions.py"
SPEC = importlib.util.spec_from_file_location("check_versions", MODULE)
assert SPEC and SPEC.loader
cv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cv)

# The README lines v0.14.0 published, verbatim.
SHIPPED_README = (
    '<img src="https://img.shields.io/badge/library-v0.14.0--candidate-3E7465"'
    ' alt="Library version 0.14.0 candidate (not published)">\n'
    "**Unreleased v0.14.0 candidate on this review branch.** Do not install this"
    " version from registries yet. **v0.13.0 is published** on PyPI and npm (2026-10-21).\n"
)
PUBLISHED_README = (
    '<img src="https://img.shields.io/badge/library-v0.14.1-3E7465" alt="Library version 0.14.1">\n'
    "**v0.14.1 is published** on PyPI and npm.\n"
)
CANDIDATE_SECURITY = (
    "| Version | Supported | Notes |\n|---|:---:|---|\n"
    "| 0.14.x | 🧪 | Unpublished source candidate under review. |\n"
    "| 0.13.x | ✅ | Latest published line. |\n"
)
PUBLISHED_SECURITY = (
    "| Version | Supported | Notes |\n|---|:---:|---|\n"
    "| 0.14.x | ✅ | Latest published line. |\n"
    "| 0.13.x | ❌ | EOL after the 2026-12-17 v0.14.0 release. |\n"
)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A published-looking repository root that each test then spoils."""
    def write(readme: str = PUBLISHED_README,
        security: str = PUBLISHED_SECURITY,
        npm_readme: str = "# @agentegrity/client\n",
    ) -> None:
        (tmp_path / "README.md").write_text(readme, encoding="utf-8")
        (tmp_path / "SECURITY.md").write_text(security, encoding="utf-8")
        package = tmp_path / "clients" / "typescript" / "packages" / "client"
        package.mkdir(parents=True, exist_ok=True)
        (package / "README.md").write_text(npm_readme, encoding="utf-8")

    monkeypatch.setattr(cv, "ROOT", tmp_path)
    write()
    return write


def test_a_published_release_passes(repo) -> None:
    assert cv.check_release_ready("0.14.1")


def test_the_readme_v0_14_0_shipped_fails(repo) -> None:
    repo(readme=SHIPPED_README)
    assert not cv.check_release_ready("0.14.0")


def test_a_candidate_branch_still_passes_the_everyday_badge_check(repo) -> None:
    """Why release mode exists: the everyday check reads the candidate badge as v0.14.0."""
    repo(readme=SHIPPED_README)
    assert cv.check_readme_badge("0.14.0")


def test_a_stale_published_claim_fails(repo) -> None:
    repo(readme=PUBLISHED_README.replace("v0.14.1 is published", "v0.14.0 is published"))
    assert not cv.check_release_ready("0.14.1")


def test_candidate_wording_in_an_npm_readme_fails(repo) -> None:
    repo(npm_readme="Do not install this version from registries yet.\n")
    assert not cv.check_release_ready("0.14.1")


def test_a_candidate_security_line_fails(repo) -> None:
    repo(security=CANDIDATE_SECURITY)
    assert not cv.check_release_ready("0.14.1")
