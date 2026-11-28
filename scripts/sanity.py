#!/usr/bin/env python3
"""Quick checks of the repo's rules, that read the sources and build nothing.

    python3 scripts/sanity.py unsafe    # `unsafe` only where lib.rs allows it, each file in docs/soundness.md
    python3 scripts/sanity.py tests     # the integration tests are one binary, `tests/it/`
    python3 scripts/sanity.py numerics  # integer arithmetic and casts say what overflow does

None takes arguments; each prints what breaks its rule, file and line, and
what to do. Each command's rules are below, and in `sanity.py <command>
-h`. The rules themselves are in docs/contributing.md.

Standard library only. Every command exits non-zero on failure.
"""

from __future__ import annotations

import argparse
import inspect
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def manifest() -> str:
    return (ROOT / "Cargo.toml").read_text(encoding="utf-8")


def lint_table(name: str) -> str | None:
    """The body of `Cargo.toml`'s `[lints.<name>]`."""
    table = re.search(rf"^\[lints\.{name}\]\n(.*?)(?=^\[|\Z)", manifest(), re.M | re.S)
    return table.group(1) if table else None


def sources() -> list[Path]:
    """Every Rust file of the crate's: its sources, tests and build script."""
    files = sorted((ROOT / "src").rglob("*.rs")) + sorted((ROOT / "tests").rglob("*.rs"))
    return files + [p for p in [ROOT / "build.rs"] if p.exists()]


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


# --- unsafe -------------------------------------------------------------------

# The one file that may allow `unsafe_code`: the crate's root, for the whole
# crate (the signal handler, the system's functions, a test's raw calls).
UNSAFE_ALLOWED = {"src/lib.rs"}
ALLOW_UNSAFE = re.compile(r"#!?\[\s*(?:allow|expect)\s*\([^\]]*\bunsafe_code\b", re.S)
# `unsafe` as code: a block, a function, an impl, an extern block or an
# attribute (`#[unsafe(no_mangle)]`). Not the word in a comment or a lint.
UNSAFE_CODE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|extern\b|trait\b)|#!?\[\s*unsafe\s*\(")
SOUNDNESS = ROOT / "docs" / "soundness.md"


def without_comments(text: str) -> str:
    """`text` with each `//` comment blanked, lines kept."""
    return re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), text)


def soundness_rows() -> set[str]:
    """The files named in the first column of soundness.md's table of each
    `unsafe`, as `src/`-relative paths."""
    text = SOUNDNESS.read_text(encoding="utf-8")
    section = re.search(r"^## Each `unsafe`\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    named = set()
    for line in (section.group(1) if section else "").splitlines():
        if not line.startswith("| `"):
            continue
        first = line.split("|")[1]
        named.update(m for m in re.findall(r"`([\w/]+\.rs)`", first))
    return named


def cmd_unsafe(args: argparse.Namespace) -> int:
    """`unsafe` stays where the crate says why it is sound: `Cargo.toml`
    denies `unsafe_code` and `unsafe_op_in_unsafe_fn`, and turns on clippy's
    `undocumented_unsafe_blocks` (a `// SAFETY:` comment on each block and
    impl); only the files in `UNSAFE_ALLOWED` in this script (the crate's
    root) allow `unsafe_code` back. Each file under `src/` with `unsafe` in
    its code has a row in docs/soundness.md's "Each `unsafe`" table (by its
    path below `src/`), and each file a row names is there."""
    problems = []
    rust = lint_table("rust") or ""
    for lint in ("unsafe_code", "unsafe_op_in_unsafe_fn"):
        if not re.search(rf'^{lint}\s*=\s*"(deny|forbid)"', rust, re.M):
            problems.append(f'Cargo.toml: [lints.rust] must set {lint} = "deny"')
    if not re.search(r'^undocumented_unsafe_blocks\s*=\s*"(warn|deny|forbid)"', lint_table("clippy") or "", re.M):
        problems.append('Cargo.toml: [lints.clippy] must set undocumented_unsafe_blocks = "warn"')

    named = soundness_rows()
    for path in sources():
        text = path.read_text(encoding="utf-8")
        code = without_comments(text)
        for match in ALLOW_UNSAFE.finditer(code):
            if rel(path) not in UNSAFE_ALLOWED:
                line = code.count("\n", 0, match.start()) + 1
                problems.append(f"{rel(path)}:{line}: allows unsafe_code: only {', '.join(sorted(UNSAFE_ALLOWED))} may")
        under_src = path.relative_to(ROOT / "src").as_posix() if path.is_relative_to(ROOT / "src") else None
        if under_src and UNSAFE_CODE.search(code) and under_src not in named:
            problems.append(f"{rel(path)}: has unsafe, and no row in docs/soundness.md's table: add one for each")
    for name in sorted(named):
        if not (ROOT / "src" / name).exists():
            problems.append(f"docs/soundness.md: names src/{name}, which isn't there: take its rows off or fix the path")

    for problem in problems:
        print(problem)
    if problems:
        return 1
    print("unsafe is allowed at the crate's root alone, and each file with it is in docs/soundness.md")
    return 0


# --- Tests --------------------------------------------------------------------

# Integration tests that are binaries of their own, and why. The others are
# modules of the one test binary, `tests/it/`: cargo makes each file right
# under `tests/` a binary, and a change below links every one. The ones
# with `harness = false` in Cargo.toml (a `main` of their own) need no entry.
OWN_TEST_BINARIES: dict[str, str] = {}


def cmd_tests(args: argparse.Namespace) -> int:
    """The integration tests are one binary, `tests/it/` (each file a module
    of `tests/it/main.rs`), so that a change below links it once, not once
    per file. A file right under `tests/` is a binary of its own: only one
    with `harness = false` in Cargo.toml, or one in `OWN_TEST_BINARIES` in
    this script with its reason. And a file in `tests/it/` that `main.rs`
    doesn't declare is never built, so its tests never run."""
    problems = []
    tests = ROOT / "tests"
    harnessless = set(re.findall(r'\[\[test\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nharness\s*=\s*false', manifest()))
    for path in sorted(tests.glob("*.rs")):
        if path.stem not in harnessless and rel(path) not in OWN_TEST_BINARIES:
            problems.append(
                f"{rel(path)}: a test binary of its own: make it a module of tests/it/ "
                "(or, if it can't share a process, list it in OWN_TEST_BINARIES with why)"
            )
    main = tests / "it" / "main.rs"
    if main.exists():
        declared = set(re.findall(r"^\s*(?:pub\s+)?mod\s+(\w+)\s*;", main.read_text(encoding="utf-8"), re.M))
        for path in sorted((tests / "it").glob("*.rs")):
            if path.stem != "main" and path.stem not in declared:
                problems.append(f"{rel(path)}: not a module of tests/it/main.rs, so never built: add `mod {path.stem};`")
    for name in sorted(OWN_TEST_BINARIES):
        if not (ROOT / name).exists():
            problems.append(f"{name}: in OWN_TEST_BINARIES but not there any more: take it off")

    for problem in problems:
        print(problem)
    if problems:
        return 1
    print("the integration tests are one binary (but for the listed ones)")
    return 0


# --- Numerics -------------------------------------------------------------------

# The lints that make integer arithmetic and casts say what overflow does
# (the rules are in docs/contributing.md).
NUMERIC_LINTS = (
    "arithmetic_side_effects",
    "cast_possible_truncation",
    "cast_sign_loss",
    "cast_possible_wrap",
)
TESTS_REASON = "tests"

ATTRIBUTE_START = re.compile(r"#(!?)\[")
LINT_LEVEL = re.compile(r"\b(allow|expect)\s*\(")
REASON = re.compile(r'\breason\s*=\s*"((?:[^"\\]|\\.)*)"', re.S)


def rust_attributes(text: str):
    """Each attribute in `text` (comments left out): (line, inner, its text
    between the brackets)."""
    code = re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), text)
    for match in ATTRIBUTE_START.finditer(code):
        depth, i, in_string = 1, match.end(), False
        while i < len(code) and depth:
            c = code[i]
            if in_string:
                if c == "\\":
                    i += 1
                elif c == '"':
                    in_string = False
            elif c == '"':
                in_string = True
            elif c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
            i += 1
        line = code.count("\n", 0, match.start()) + 1
        yield line, match.group(1) == "!", code[match.end() : i - 1]


def numeric_lints_in(body: str) -> set[str]:
    return {lint for lint in NUMERIC_LINTS if re.search(rf"\bclippy::{lint}\b", body)}


def crate_roots() -> list[Path]:
    """The library's and the binaries' roots."""
    roots = [ROOT / "src" / "lib.rs", ROOT / "src" / "main.rs"]
    roots += sorted((ROOT / "src" / "bin").glob("*.rs"))
    roots += [ROOT / p for p in re.findall(r'^path\s*=\s*"([^"]+\.rs)"', manifest(), re.M)]
    return sorted({p for p in roots if p.exists() and "tests" not in p.relative_to(ROOT).parts})


def test_roots() -> list[Path]:
    """The integration tests' roots: each file right under `tests/`, and each
    `tests/<dir>/main.rs`."""
    tests = ROOT / "tests"
    return sorted(set(tests.glob("*.rs")) | set(tests.glob("*/main.rs")))


def numerics_problems() -> list[str]:
    problems = []
    lints = lint_table("clippy")
    for lint in NUMERIC_LINTS:
        if not lints or not re.search(rf'^{lint}\s*=\s*"(warn|deny|forbid)"', lints, re.M):
            problems.append(f'Cargo.toml: [lints.clippy] must set {lint} = "warn"')

    roots = set(crate_roots())
    tests = set(test_roots())
    for path in sources():
        where_file = rel(path)
        # What each root must allow: the lints for its tests, the crate's
        # own `cfg(test)` code or its integration tests.
        if path in roots:
            needed = "tests"
        elif path in tests:
            needed = "integration tests"
        else:
            needed = None
        found = False
        for line, inner, body in rust_attributes(path.read_text(encoding="utf-8")):
            lints = numeric_lints_in(body)
            if not lints:
                continue
            level = LINT_LEVEL.search(body)
            reason = REASON.search(body)
            reason = reason.group(1) if reason else None
            where = f"{where_file}:{line}"
            is_cfg_test = re.match(r"\s*cfg_attr\s*\(\s*test\s*,", body) is not None
            if level and level.group(1) == "expect" and not is_cfg_test:
                if not reason or not reason.strip():
                    problems.append(f"{where}: #[expect] without a reason: say why it can't overflow")
                continue
            fits = inner and reason == TESTS_REASON and (
                (needed == "tests" and is_cfg_test) or (needed == "integration tests" and not is_cfg_test)
            )
            if not fits:
                problems.append(
                    f"{where}: allows {', '.join(sorted(lints))}: write what overflow does "
                    '(docs/contributing.md), or #[expect(..., reason = "why it can\'t")]'
                )
                continue
            missing = set(NUMERIC_LINTS) - lints
            if missing:
                problems.append(f"{where}: also allow {', '.join(sorted(missing))}")
            found = True
        if needed and not found:
            if needed == "tests":
                want = f'#![cfg_attr(test, allow(<the lints>, reason = "{TESTS_REASON}"))]'
            else:
                want = f'#![allow(<the lints>, reason = "{TESTS_REASON}")]'
            problems.append(f"{where_file}: a {'crate' if path in roots else 'test'} root needs {want}")
    return problems


def cmd_numerics(args: argparse.Namespace) -> int:
    """Integer arithmetic and casts say what overflow does (the rules are in
    docs/contributing.md): `Cargo.toml` turns on clippy's
    arithmetic_side_effects, cast_possible_truncation, cast_sign_loss and
    cast_possible_wrap. Allowing them takes one of two lines, each at a root
    of its own: a crate root's (the library's or a binary's)
    `#![cfg_attr(test, allow(..., reason = "tests"))]` (its `cfg(test)`
    code), and an integration test root's `#![allow(..., reason =
    "tests")]`. Each root has its line. Anywhere else an exception is
    `#[expect(lint, reason = "...")]` with why it can't overflow: it fails
    once nothing overflows there any more."""
    problems = numerics_problems()
    for problem in problems:
        print(problem)
    if problems:
        return 1
    print("integer overflow is spelled out")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    def command(name: str, func, help: str) -> None:
        """A subcommand, described by its function's docstring in its `-h`."""
        sub.add_parser(
            name,
            help=help,
            description=inspect.cleandoc(func.__doc__),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        ).set_defaults(func=func)

    command("unsafe", cmd_unsafe, "check that unsafe is allowed at the root alone, and each file is in soundness.md")
    command("tests", cmd_tests, "check that the integration tests are one binary, tests/it/")
    command("numerics", cmd_numerics, "check that integer arithmetic and casts say what overflow does")

    # Every command's own help, so that `sanity.py -h` explains each rule.
    parser.epilog = "\n".join(f"--- {name} ---\n\n{p.format_help()}" for name, p in sub.choices.items())

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
