#!/usr/bin/env python3
"""Fail if the justfile `check` recipe omits a command that ci.yml runs."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def ci_run_commands(ci_yml: str) -> list[str]:
    commands: list[str] = []
    for raw in ci_yml.splitlines():
        line = raw.strip()
        if line.startswith("- run:"):
            commands.append(line[len("- run:") :].strip())
        elif line.startswith("run:"):
            commands.append(line[len("run:") :].strip())
    return commands


def just_check_commands(justfile: str) -> list[str]:
    commands: list[str] = []
    in_check = False
    for raw in justfile.splitlines():
        if raw.startswith("check:"):
            in_check = True
            continue
        if in_check:
            if raw and not raw.startswith((" ", "\t")):
                break
            stripped = raw.strip()
            if stripped and not stripped.startswith("#"):
                commands.append(stripped)
    return commands


def normalize(command: str) -> str:
    command = re.sub(r"\s+", " ", command).strip()
    return command.replace('RUSTDOCFLAGS="-D warnings" ', "")


def main() -> int:
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    just = (ROOT / "justfile").read_text()
    ci_cmds = [normalize(command) for command in ci_run_commands(ci)]
    just_cmds = [normalize(command) for command in just_check_commands(just)]
    missing = [command for command in ci_cmds if command not in just_cmds]
    if missing:
        print("justfile check is missing CI commands:")
        for command in missing:
            print(f"  {command}")
        return 1
    print("justfile check includes every ci.yml run command")
    return 0


if __name__ == "__main__":
    sys.exit(main())
