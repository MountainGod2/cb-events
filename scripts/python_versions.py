"""Read project Python-version policy from pyproject.toml."""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"


@dataclass(frozen=True)
class _ProjectData:
    """Parsed project metadata needed for Python-version policy operations."""

    policy: dict[str, object]
    supported: list[str]
    ruff_target: str
    pyrefly_version: str


def _load_project_data() -> _ProjectData:
    with PYPROJECT.open("rb") as file:
        pyproject = tomllib.load(file)

    policy = pyproject["tool"]["cb-events"]
    supported = _supported_versions_from_classifiers(pyproject)
    ruff_target = pyproject["tool"]["ruff"]["target-version"]
    pyrefly_version = pyproject["tool"]["pyrefly"]["python-version"]
    if not isinstance(ruff_target, str):
        msg = "tool.ruff.target-version must be a string"
        raise SystemExit(msg)
    if not isinstance(pyrefly_version, str):
        msg = "tool.pyrefly.python-version must be a string"
        raise SystemExit(msg)
    return _ProjectData(
        policy=policy,
        supported=supported,
        ruff_target=ruff_target,
        pyrefly_version=pyrefly_version,
    )


def _supported_versions_from_classifiers(project: dict[str, Any]) -> list[str]:
    classifiers = project["project"]["classifiers"]
    if not isinstance(classifiers, list):
        msg = "project.classifiers must be a list of strings"
        raise SystemExit(msg)
    versions = sorted(
        (
            classifier.removeprefix("Programming Language :: Python :: ")
            for classifier in classifiers
            if isinstance(classifier, str)
            and classifier.startswith("Programming Language :: Python :: 3.")
        ),
        key=lambda value: tuple(int(part) for part in value.split(".")),
    )
    if not versions:
        msg = "No supported Python versions found in project classifiers."
        raise SystemExit(msg)
    return versions


def _string_policy(policy: dict[str, object], key: str) -> str:
    value = policy[key]
    if not isinstance(value, str):
        msg = f"{key} must be a string"
        raise SystemExit(msg)
    return value


def main(argv: list[str] | None = None) -> int:
    """Print or validate the configured Python version policy."""
    parser = argparse.ArgumentParser()
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--shell", action="store_true")
    output.add_argument("--github-matrix", action="store_true")
    output.add_argument("--lint-python", action="store_true")
    output.add_argument("--lowest-direct-python", action="store_true")
    output.add_argument("--cross-platform-python", action="store_true")
    output.add_argument("--github-outputs", action="store_true")
    output.add_argument("--validate", action="store_true")
    args = parser.parse_args(argv)

    project_data = _load_project_data()
    policy = project_data.policy
    supported = project_data.supported

    if args.shell:
        sys.stdout.write(" ".join(supported) + "\n")
    elif args.github_matrix:
        sys.stdout.write(json.dumps(supported) + "\n")
    elif args.lint_python:
        sys.stdout.write(_string_policy(policy, "lint-python-version") + "\n")
    elif args.lowest_direct_python:
        sys.stdout.write(_string_policy(policy, "lowest-direct-python-version") + "\n")
    elif args.cross_platform_python:
        sys.stdout.write(_string_policy(policy, "cross-platform-python-version") + "\n")
    elif args.github_outputs:
        sys.stdout.write(f"matrix={json.dumps(supported)}\n")
        sys.stdout.write(f"lint-python={_string_policy(policy, 'lint-python-version')}\n")
        sys.stdout.write(
            f"lowest-direct-python={_string_policy(policy, 'lowest-direct-python-version')}\n"
        )
        sys.stdout.write(
            f"cross-platform-python={_string_policy(policy, 'cross-platform-python-version')}\n"
        )
    elif args.validate:
        operational_versions = {
            _string_policy(policy, "lint-python-version"),
            _string_policy(policy, "lowest-direct-python-version"),
            _string_policy(policy, "cross-platform-python-version"),
        }
        unsupported = {
            version
            for version in operational_versions
            if version not in set(supported)
            and not any(
                version.startswith(f"{supported_version}.") for supported_version in supported
            )
        }
        if unsupported:
            msg = (
                "Operational Python versions must belong to the supported project classifiers: "
                f"{sorted(unsupported)}"
            )
            raise SystemExit(msg)
        minimum = supported[0]
        if project_data.ruff_target != f"py{minimum.replace('.', '')}":
            msg = (
                "Ruff target-version does not match the minimum supported Python: "
                f"{project_data.ruff_target} != py{minimum.replace('.', '')}"
            )
            raise SystemExit(msg)
        if project_data.pyrefly_version != minimum:
            msg = (
                "pyrefly python-version does not match the minimum supported Python: "
                f"{project_data.pyrefly_version} != {minimum}"
            )
            raise SystemExit(msg)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
