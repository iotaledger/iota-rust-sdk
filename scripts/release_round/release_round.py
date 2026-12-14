#!/usr/bin/env python3
"""Release the due crates and the bindings in one PR.

- `bump` bumps the crates `release_status.py` reports as due, the packages
  named in overrides and, when any crate is released, the bindings, and
  writes their changelog entries. It prints the PR body.
- `pending` lists the packages whose version changed between two revisions,
  as `<package> <version>` lines: `release.yml` releases each once a round is
  merged, and the release check packages the crates.
- `versions` prints the version of each package given at a revision, as
  `<package> <version>` lines.
- `unpublished` reads `<package> <version>` lines and lists the crates among
  them whose version is not on crates.io yet.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "release_status"))
import release_status  # noqa: E402

# The bumps `cargo release version` and `bump_version.sh` both accept.
LEVELS = ["major", "minor", "patch", "release", "rc", "beta", "alpha"]
# Stable bumps, smallest first, to raise one to the minimum a crate needs.
STABLE = ["patch", "minor", "major"]
SEMVER = re.compile(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?")
BINDINGS = {
    "iota-csharp-sdk": "bindings/csharp",
    "iota-go-sdk": "bindings/go",
    "iota-kotlin-sdk": "bindings/kotlin",
    "iota-python-sdk": "bindings/python",
    "iota-swift-sdk": "bindings/swift",
    "iota-wasm-sdk": "bindings/wasm",
}


def call(*cmd: str) -> str:
    """Run `cmd` from the workspace root, passing its stderr through, and
    return its stdout."""
    result = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, text=True)
    if result.returncode != 0:
        sys.exit(f"`{' '.join(cmd)}` failed")
    return result.stdout


def show(rev: str, path: str) -> str | None:
    result = subprocess.run(
        ["git", "show", f"{rev}:{path}"], cwd=ROOT, capture_output=True, text=True
    )
    return result.stdout if result.returncode == 0 else None


def first_match(pattern: str, text: str | None) -> str | None:
    match = re.search(pattern, text or "", re.MULTILINE)
    return match.group(1) if match else None


def crate_version(rev: str, crate: release_status.Crate) -> str | None:
    manifest = show(rev, f"{crate.dir}/Cargo.toml")
    return tomllib.loads(manifest)["package"]["version"] if manifest else None


def binding_version(rev: str, name: str) -> str | None:
    """The version a binding releases at `rev`: its version file, or the top
    changelog entry for Go and Swift, which have none."""
    root = BINDINGS[name]
    match name:
        case "iota-csharp-sdk":
            csproj = show(rev, f"{root}/src/IotaSdk/IotaSdk.csproj")
            return first_match(r"<PackageVersion>(.+?)</PackageVersion>", csproj)
        case "iota-go-sdk" | "iota-swift-sdk":
            return first_match(r"^## \[(.+?)\]", show(rev, f"{root}/CHANGELOG.md"))
        case "iota-kotlin-sdk":
            return first_match(r'^version = "(.+)"', show(rev, f"{root}/build.gradle.kts"))
        case "iota-python-sdk":
            pep440 = first_match(r'^version = "(.+)"', show(rev, f"{root}/src/pyproject.toml"))
            if pep440 is None:
                return None
            script = 'source .github/bump_version.sh && pep440_to_semver "$1"'
            return call("bash", "-c", script, "_", pep440).strip()
        case "iota-wasm-sdk":
            package = show(rev, f"{root}/package.json")
            return json.loads(package)["version"] if package else None
    raise ValueError(name)


def on_crates_io(name: str, version: str) -> bool:
    """Whether crates.io has `version` of `name`, read from its sparse index."""
    lower = name.lower()
    if len(lower) <= 2:
        path = f"{len(lower)}/{lower}"
    elif len(lower) == 3:
        path = f"3/{lower[0]}/{lower}"
    else:
        path = f"{lower[:2]}/{lower[2:4]}/{lower}"
    try:
        with urllib.request.urlopen(f"https://index.crates.io/{path}", timeout=30) as response:
            index = response.read().decode()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise
    return any(json.loads(line)["vers"] == version for line in index.splitlines() if line)


def parse_overrides(text: str, crates: dict[str, release_status.Crate]) -> dict[str, str]:
    overrides = {}
    for item in text.split():
        name, _, value = item.partition("=")
        if name not in crates and name not in BINDINGS:
            sys.exit(f"override `{item}`: unknown package `{name}`")
        if value not in LEVELS and not SEMVER.fullmatch(value):
            sys.exit(f"override `{item}`: expected one of {', '.join(LEVELS)} or a version")
        overrides[name] = value
    return overrides


def parse_bindings(text: str) -> set[str]:
    bindings = set()
    for item in text.split():
        if item == "none":
            continue
        name = item if item in BINDINGS else f"iota-{item}-sdk"
        if name not in BINDINGS:
            sys.exit(f"unknown binding `{item}`")
        bindings.add(name)
    return bindings


def at_least(level: str, minimum: str | None) -> str:
    """`level`, raised to `minimum` when both are stable bumps."""
    if minimum in STABLE and level in STABLE and STABLE.index(level) < STABLE.index(minimum):
        return minimum
    return level


def bump_crate(crate: release_status.Crate, value: str, commit: str) -> str:
    call("cargo", "release", "version", value, "-p", crate.name, "--execute", "--no-confirm")
    manifest = tomllib.loads((ROOT / crate.dir / "Cargo.toml").read_text())
    version = manifest["package"]["version"]
    call("./.github/gen_changelog.sh", crate.name, crate.dir, commit, version, "true")
    return version


def bump_binding(name: str, value: str, commit: str) -> str:
    level, version = (value, "") if value in LEVELS else ("", value)
    return call("./.github/bump_binding.sh", name, level, version, commit).strip()


def bump(level: str, overrides_text: str, bindings_text: str) -> None:
    crates = release_status.load_crates()
    order = release_status.publish_order(crates)
    overrides = parse_overrides(overrides_text, crates)
    bindings = parse_bindings(bindings_text)
    # Dependencies first, as `inspect_crate` reads their verdict.
    for name in order:
        release_status.inspect_crate(crates[name], "HEAD", crates)

    # (package, bump, reasons)
    planned = []
    for name in order:
        crate = crates[name]
        if name in overrides:
            planned.append((name, overrides[name], crate.reasons if crate.due else ["override"]))
        elif crate.due:
            planned.append((name, at_least(level, crate.level), crate.reasons))
    any_crate = bool(planned)
    for name in BINDINGS:
        if name in overrides:
            planned.append((name, overrides[name], ["override"]))
        elif any_crate and name in bindings:
            planned.append((name, level, []))
    if not planned:
        print("Nothing to release", file=sys.stderr)
        return

    commit = release_status.git("rev-parse", "HEAD").strip()
    rows = []
    # `release.yml` releases the packages whose version changed, so a bump that
    # lands on the current version would leave its package unreleased.
    unchanged = []
    for name, value, reasons in planned:
        if name in crates:
            current = crate_version("HEAD", crates[name])
            version = bump_crate(crates[name], value, commit)
        else:
            current = binding_version("HEAD", name)
            version = bump_binding(name, value, commit)
        if version == current:
            unchanged.append(f"  {name} {version}")
        rows.append(f"| `{name}` | {value} | {version} | {', '.join(reasons)} |")
    if unchanged:
        sys.exit(
            "The bump leaves these packages at their current version, so merging the round"
            " wouldn't release them. If an earlier release of that version failed, re-run it;"
            " otherwise override the package with another version:\n" + "\n".join(unchanged)
        )

    print(
        "\n".join(
            [
                "Releases the crates `make release-status` reports as due, the overrides and,"
                " with any crate, the bindings.",
                "",
                "| Package | Bump | Version | Reasons |",
                "| --- | --- | --- | --- |",
                *rows,
                "",
                "To change a version, edit it and the matching `CHANGELOG.md` header in this PR."
                " Merging it publishes every package whose version it changed.",
            ]
        )
    )


def pending(base: str, head: str, crates_only: bool) -> None:
    crates = release_status.load_crates()
    versions = [
        (name, crate_version(base, crates[name]), crate_version(head, crates[name]))
        for name in release_status.publish_order(crates)
    ]
    if not crates_only:
        versions += [
            (name, binding_version(base, name), binding_version(head, name)) for name in BINDINGS
        ]
    for name, old, new in versions:
        if new and new != old:
            print(f"{name} {new}")


def versions(names: list[str], rev: str) -> None:
    crates = release_status.load_crates()
    for name in names:
        if name in crates:
            version = crate_version(rev, crates[name])
        elif name in BINDINGS:
            version = binding_version(rev, name)
        else:
            sys.exit(f"unknown package `{name}`")
        if version is None:
            sys.exit(f"`{name}` has no version at {rev}")
        print(f"{name} {version}")


def unpublished(lines: list[str]) -> None:
    for name, version in (line.split() for line in lines if line.strip()):
        if name.startswith("iota-sdk") and not on_crates_io(name, version):
            print(name)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)

    bump_parser = commands.add_parser("bump", help="bump the due crates and the bindings")
    bump_parser.add_argument("--level", choices=LEVELS, default="minor", help="default bump")
    bump_parser.add_argument(
        "--overrides",
        default="",
        help="space-separated <package>=<level or version>, also adding packages that aren't due",
    )
    bump_parser.add_argument(
        "--bindings",
        default="go kotlin python swift wasm",
        help="space-separated bindings to release along with the crates, or `none`",
    )

    pending_parser = commands.add_parser(
        "pending", help="list the packages whose version changed between two revisions"
    )
    pending_parser.add_argument("--base", required=True, help="revision to compare against")
    pending_parser.add_argument("--head", default="HEAD", help="revision to compare (default: HEAD)")
    pending_parser.add_argument("--crates", action="store_true", help="list the crates only")

    versions_parser = commands.add_parser("versions", help="print the version of packages")
    versions_parser.add_argument("packages", nargs="*", help="crate or binding names")
    versions_parser.add_argument("--rev", default="HEAD", help="revision to read (default: HEAD)")

    commands.add_parser(
        "unpublished",
        help="list the crates of the `<package> <version>` lines on stdin that aren't on crates.io",
    )

    args = parser.parse_args()
    if args.command == "bump":
        bump(args.level, args.overrides, args.bindings)
    elif args.command == "pending":
        pending(args.base, args.head, args.crates)
    elif args.command == "versions":
        versions(args.packages, args.rev)
    else:
        unpublished(sys.stdin.read().splitlines())


if __name__ == "__main__":
    main()
