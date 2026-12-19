#!/usr/bin/env python3
"""
Assert that every place we declare a version agrees with the canonical
version in pyproject.toml.

Checks:
  - pyproject.toml                           [project].version
  - src/agentegrity/__init__.py              __version__
  - README.md                                "library-vX.Y.Z" shields badge
  - README.md "vX.Y.Z ships" / "vX.Y.Z — ..." current-release prose
  - integrations/*/plugin.json               coding-agent plugin manifests
  - SECURITY.md                              supported-versions table

These allow a release-candidate branch's state (a "--candidate" badge, a 🧪
SECURITY.md line). --release, run only for a tagged release, refuses it
anywhere PyPI or npm would show it: a registry page is frozen once uploaded.

Mirrors clients/typescript/scripts/check-versions.ts which covers the
@agentegrity/* npm packages.

Exit code 0 on parity, 1 on drift, 2 on missing canonical version.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_MANIFESTS = (
    ROOT / "integrations" / "claude-code" / ".claude-plugin" / "plugin.json",
    ROOT / "integrations" / "codex" / "plugin.json",
)
# What a release-candidate branch says about itself; v0.14.0 shipped all of it.
CANDIDATE_WORDING = re.compile(
    r"unreleased\s+v?\d+\.\d+\.\d+|v?\d+\.\d+\.\d+[\s-]+candidate\b"
    r"|do not install|not published|review branch",
    re.IGNORECASE,
)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def fail(msg: str) -> None:
    print(f"✗ {msg}", file=sys.stderr)


def ok(msg: str) -> None:
    print(f"✓ {msg}")


def canonical_version() -> str:
    text = read(ROOT / "pyproject.toml")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        print("could not find version in pyproject.toml", file=sys.stderr)
        sys.exit(2)
    return m.group(1)


def check_init(version: str) -> bool:
    path = ROOT / "src" / "agentegrity" / "__init__.py"
    text = read(path)
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        fail(f"{path.relative_to(ROOT)} has no __version__")
        return False
    if m.group(1) != version:
        fail(f"{path.relative_to(ROOT)} __version__={m.group(1)} != pyproject {version}")
        return False
    ok(f"src/agentegrity/__init__.py __version__={version}")
    return True


def check_readme_badge(version: str) -> bool:
    path = ROOT / "README.md"
    text = read(path)
    m = re.search(r"library-v([0-9]+\.[0-9]+\.[0-9]+)-", text)
    if not m:
        fail("README.md library-vX.Y.Z badge not found")
        return False
    if m.group(1) != version:
        fail(f"README.md badge v{m.group(1)} != pyproject {version}")
        return False
    ok(f"README.md badge v{version}")
    return True


def check_readme_prose(version: str) -> bool:
    """Flag 'vX.Y.Z (current)' and 'vX.Y.Z ships' tokens in README that
    disagree with the canonical version. Roadmap bullets formatted as
    `**vA.B.C — description**` or `**vA.B.C: description**` are tolerated since
    they are historical / forward-looking entries, not present-tense claims about
    the shipped lib.
    The shields badge is checked separately by check_readme_badge."""
    path = ROOT / "README.md"
    text = read(path)
    bad: list[str] = []
    # Pattern 1: "vX.Y.Z ships ..." — a present-tense claim about the lib.
    for m in re.finditer(r"\bv(\d+\.\d+\.\d+)\s+ships\b", text):
        if m.group(1) != version:
            bad.append(f"  '{m.group(0)}' should be 'v{version} ships'")
    # Pattern 2: "(current)" tag on a roadmap bullet.
    for m in re.finditer(
        r"\*\*v(\d+\.\d+\.\d+)(?:\s+—|:)\s+[^*]*\(current\)", text
    ):
        if m.group(1) != version:
            bad.append(f"  roadmap '(current)' tag is on v{m.group(1)}, not v{version}")
    # Pattern 3: "As of vX.Y.Z the library ships ..." — present-tense claim.
    for m in re.finditer(r"As of v(\d+\.\d+\.\d+)\b", text):
        if m.group(1) != version:
            bad.append(f"  'As of v{m.group(1)}' should be 'As of v{version}'")
    if bad:
        fail(f"README.md present-tense claims disagree with v{version}:")
        for b in bad:
            print(b, file=sys.stderr)
        return False
    ok(f"README.md prose 'ships'/'(current)'/'As of' references match v{version}")
    return True


def check_plugin_manifests(version: str) -> bool:
    """The plugins only wrap `agentegrity hook`, so each ships with the library version it needs."""
    good = True
    for path in PLUGIN_MANIFESTS:
        found = json.loads(read(path)).get("version")
        if found != version:
            fail(f"{path.relative_to(ROOT)} version={found} != pyproject {version}")
            good = False
        else:
            ok(f"{path.relative_to(ROOT)} version={version}")
    return good


def check_security_policy(version: str) -> bool:
    """Keep the published line supported until a new release is approved.

    Version parity may advance on an unpublished release-candidate branch.
    Such a branch must NOT advertise an unpublished version as supported.
    """
    policy = read(ROOT / "SECURITY.md")
    supported = re.findall(r"^\| *([^|]+?) *\| *✅ *\|", policy, re.MULTILINE)
    candidate = re.findall(r"^\| *([^|]+?) *\| *🧪 *\|", policy, re.MULTILINE)
    current = ".".join(version.split(".")[:2]) + ".x"
    if candidate:
        if candidate != [current]:
            fail(f"SECURITY.md candidate versions {candidate} != [{current!r}]")
            return False
        major, minor = map(int, version.split(".")[:2])
        if minor == 0:
            fail("cannot infer preceding published minor for a .0 release candidate")
            return False
        published = f"{major}.{minor - 1}.x"
        if supported != [published]:
            fail(f"SECURITY.md supported versions {supported} != [{published!r}] during RC")
            return False
        ok(f"SECURITY.md marks {current} unpublished; {published} remains supported")
        return True
    if supported != [current]:
        fail(f"SECURITY.md supported versions {supported} != [{current!r}]")
        return False
    ok(f"SECURITY.md supports {current}")
    return True


def registry_readmes() -> list[Path]:
    """The READMEs PyPI and npm render as the packages' pages."""
    packages = ROOT / "clients" / "typescript" / "packages"
    return [ROOT / "README.md", *sorted(packages.glob("*/README.md"))]


def check_release_ready(version: str) -> bool:
    """No candidate state where a registry page shows it: those pages cannot be edited."""
    good = True
    readme = read(ROOT / "README.md")
    if not re.search(rf"library-v{re.escape(version)}-(?!-)", readme):
        fail(f"README.md badge is not exactly library-v{version}")
        good = False
    published = re.findall(r"\*\*v(\d+\.\d+\.\d+) is published\*\*", readme)
    if published != [version]:
        fail(f"README.md '**vX.Y.Z is published**' names {published}, not ['{version}']")
        good = False
    for path in registry_readmes():
        for m in CANDIDATE_WORDING.finditer(read(path)):
            fail(f"{path.relative_to(ROOT)} has candidate wording: '{m.group(0)}'")
            good = False
    if re.search(r"^\|[^|]+\| *🧪 *\|", read(ROOT / "SECURITY.md"), re.MULTILINE):
        fail("SECURITY.md still lists an unpublished candidate line")
        good = False
    if good:
        ok(f"README, npm READMEs and SECURITY.md describe a published v{version}")
    return good


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check every version declaration agrees.")
    parser.add_argument(
        "--release", action="store_true",
        help="also refuse candidate state on registry pages; for a tagged release only",
    )
    args = parser.parse_args(argv)
    version = canonical_version()
    print(f"canonical version: {version}\n")
    checks = [
        check_init(version),
        check_readme_badge(version),
        check_readme_prose(version),
        check_plugin_manifests(version),
        check_security_policy(version),
    ]
    if args.release:
        checks.append(check_release_ready(version))
    if not all(checks):
        print("\nVersion drift detected. Bump every site together.", file=sys.stderr)
        return 1
    print(f"\nAll Python sites match pyproject version {version}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
