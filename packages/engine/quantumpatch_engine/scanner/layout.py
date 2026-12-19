"""Which folders hold tests, read from the project's own test setup.

Folder names catch the usual layouts (`test/`, `__tests__/`, `*.spec.ts`; see engine.TEST_DIRS). Projects
also keep tests elsewhere (`tap/`, `conformance/`, `tools/test-dist.js`), and their configuration says
so. This reads:

* **package.json scripts.** A script is a test script by its name (`test`, `test:dist`, `e2e`, `tap:node`,
  `coverage`...) or by the runner it calls (`mocha`, `jest`, `vitest`, `node --test`...). The files and
  folders it runs are tests. A file's top folder counts too (`tap/.node.sh` -> `tap/`), unless that
  folder ships: a build, release or start script uses it, the package's entry points (`main`,
  `exports`, `bin`, `files`...) are in it, the main tsconfig compiles it, or it holds another package.
* **pytest `testpaths`** (pyproject.toml, pytest.ini, setup.cfg, tox.ini).
* **Playwright `testDir`.**

Scripts that are neither tests nor builds (lint, format, docs) are ignored: they list source folders too.
"""

from __future__ import annotations

import configparser
import json
import os
import re
import shlex
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

_TEST_WORDS = {"test", "tests", "spec", "specs", "e2e", "tap", "coverage", "cover", "conformance", "integration",
               "unit", "smoke", "bench", "benchmark", "benchmarks", "cypress", "cy", "playwright", "jest", "mocha",
               "vitest", "ava", "karma", "jasmine", "pretest", "posttest", "testall"}
_BUILD_WORDS = {"build", "prepare", "prepack", "postpack", "prepublish", "prepublishonly", "publish", "release",
                "bundle", "compile", "start", "prestart", "serve", "dev", "deploy", "install", "preinstall",
                "postinstall", "package", "pack", "generate", "gen", "sbom"}
_RUNNERS = {"mocha", "jest", "vitest", "tap", "ava", "jasmine", "karma", "cypress", "playwright", "c8", "nyc",
            "uvu", "tape", "lab", "qunit", "wdio", "testcafe"}
_SPLIT = re.compile(r"&&|\|\||;|\|")
_WRAPPERS = {"npx", "cross-env", "env", "dotenv", "time", "exec", "pnpm", "yarn", "bunx", "--"}
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_GLOB = re.compile(r"[*?{\[]")
_ARG_TAKERS = {"-p", "--project", "cd", "--prefix", "-C", "--cwd", "--report-dir", "--temp-dir", "-o", "--out",
               "--output", "--outDir", "--outdir", "-d", "--out-dir"}
_MAX_PACKAGES = 300
_MAX_BYTES = 1024 * 1024


@dataclass(frozen=True)
class TestLayout:
    """Repo-relative POSIX folders and files that hold tests, each with the reason."""

    dirs: dict[str, str] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)

    def contains(self, rel: str) -> bool:
        if rel in self.files:
            return True
        return any(rel == d or rel.startswith(d + "/") for d in self.dirs)

    def reasons(self) -> dict[str, str]:
        return {**{d + "/": why for d, why in self.dirs.items()}, **self.files}


def detect_test_layout(root: str | Path) -> TestLayout:
    root = Path(root).resolve()
    dirs: dict[str, str] = {}
    files: dict[str, str] = {}
    packages = {p: _load(p) for p in _find(root, {"package.json"})}
    shipping_packages = {p.parent for p, data in packages.items() if _package_ships(data)}
    for manifest, data in packages.items():
        if data is not None:
            _from_package(root, manifest, data, shipping_packages, dirs, files)
    for config in _find(root, {"pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini"}):
        for d in _pytest_testpaths(config):
            _add_dir(root, config.parent, d, f"pytest testpaths in {_rel(root, config)}", dirs)
    for config in _find(root, {"playwright.config.ts", "playwright.config.js", "playwright.config.mjs",
                                "playwright.config.cjs", "playwright.config.mts"}):
        m = re.search(r"""testDir\s*:\s*['"`]([^'"`]+)['"`]""", _read(config) or "")
        if m:
            _add_dir(root, config.parent, m.group(1), f"Playwright testDir in {_rel(root, config)}", dirs)
    return TestLayout(dirs, files)


# --------------------------------------------------------------------------- package.json

def _load(manifest: Path) -> dict | None:
    try:
        data = json.loads(_read(manifest) or "")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _package_ships(data: dict | None) -> bool:
    """A package that is published, has entry points, or is built, released or started. A private
    package with none of these (a harness for running tests in another runtime) doesn't ship."""
    if data is None:
        return True  # unreadable: assume it ships
    if not data.get("private") or any(data.get(k) for k in ("main", "module", "exports", "bin", "browser")):
        return True
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    return any(_script_kind(name, cmd) == "build" for name, cmd in scripts.items() if isinstance(cmd, str))


def _from_package(root: Path, manifest: Path, data: dict, package_dirs: set[Path], dirs: dict, files: dict) -> None:
    pkg = manifest.parent
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    shipped: set[str] = set()  # package-relative paths that ship or build
    for key in ("main", "module", "browser", "types", "typings", "bin", "exports", "files"):
        shipped.update(_strings(data.get(key)))
    shipped.update(_tsconfig_paths(pkg))
    tests: list[tuple[str, str]] = []  # (package-relative path, script name)
    for name, command in scripts.items():
        if not isinstance(command, str):
            continue
        kind = _script_kind(name, command)
        if kind is None:
            continue
        for ref in _references(command, pkg, root):
            (shipped.add(ref) if kind == "build" else tests.append((ref, name)))
    shipped_norm = {_norm(s) for s in shipped if _norm(s)}
    nested = {d.relative_to(pkg).as_posix() for d in package_dirs if d != pkg and _is_within(d, pkg)}
    for ref, script in tests:
        why = f'package.json script "{script}" ({_rel(root, manifest)})'
        is_dir = (pkg / ref).is_dir()
        candidate = ref if is_dir else (ref.split("/", 1)[0] if "/" in ref else None)
        if candidate and _ships(candidate, shipped_norm, nested):
            candidate = None
        if candidate:
            dirs.setdefault(_join(pkg, root, candidate), why)
        elif not is_dir:
            files.setdefault(_join(pkg, root, ref), why)


def _script_kind(name: str, command: str) -> str | None:
    words = set(re.split(r"[:\-_.\s/]+", name.lower()))
    if words & _TEST_WORDS or any(w.startswith("test") for w in words):
        return "test"
    if words & _BUILD_WORDS:
        return "build"
    if _programs(command) & _RUNNERS or re.search(r"\bnode\b[^&|;]*\s--test\b", command):
        return "test"
    return None


def _programs(command: str) -> set[str]:
    """The program each part of a command runs: `cross-env X=1 npx mocha a` -> mocha; bash -c '...' -> inside."""
    out: set[str] = set()
    for part in _SPLIT.split(command):
        tokens = _tokens(part)
        while tokens and (tokens[0] in _WRAPPERS or _ENV_ASSIGN.match(tokens[0]) or tokens[0].startswith("-")):
            tokens = tokens[1:]
        if not tokens:
            continue
        if tokens[0] in {"bash", "sh"} and "-c" in tokens[1:-1]:
            out |= _programs(tokens[tokens.index("-c") + 1])
        else:
            out.add(PurePosixPath(tokens[0]).name)
    return out


def _references(command: str, pkg: Path, root: Path) -> list[str]:
    """Package-relative files and folders a script command names that exist (globs cut at the wildcard)."""
    out: list[str] = []
    for part in _SPLIT.split(command):
        tokens = _tokens(part)
        skip_next = False
        for tok in tokens:
            if skip_next:
                skip_next = False
                continue
            if tok in _ARG_TAKERS:
                skip_next = True
                continue
            if tok.startswith("-"):
                if "=" in tok and tok.split("=", 1)[0] not in _ARG_TAKERS:
                    tok = tok.split("=", 1)[1]
                else:
                    continue
            if " " in tok:  # bash -c '...': read the inner command too
                out.extend(_references(tok, pkg, root))
                continue
            path = _norm(_glob_base(tok.strip("'\"")))
            if not path or path.split("/", 1)[0] in {"node_modules", ".."} or "$" in path:
                continue
            target = (pkg / path)
            try:
                if not target.exists() or not _is_within(target.resolve(), root):
                    continue
            except OSError:
                continue
            out.append(path)
    return out


def _glob_base(path: str) -> str:
    """The folder a glob starts from: 'test/test*' -> 'test', 'src/**/*.ts' -> 'src', 'a.js' -> 'a.js'."""
    head = _GLOB.split(path, 1)
    if len(head) == 1:
        return path
    return head[0].rsplit("/", 1)[0] if "/" in head[0] else ""


def _tokens(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _ships(candidate: str, shipped: set[str], nested: set[str]) -> bool:
    """A folder ships if an entry point, a build script or the tsconfig uses it, or another package is in it."""
    for s in shipped:
        if s == candidate or s.startswith(candidate + "/"):
            return True
    return any(n == candidate or n.startswith(candidate + "/") for n in nested)


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return []


def _tsconfig_paths(pkg: Path) -> list[str]:
    """What the package's own tsconfig files compile (not tsconfig.test.json and the like)."""
    out: list[str] = []
    for config in sorted(pkg.glob("tsconfig*.json")):
        if re.search(r"test|spec|e2e|bench", config.name, re.IGNORECASE):
            continue
        data = _jsonc(_read(config) or "")
        if not isinstance(data, dict):
            continue
        out.extend(_strings(data.get("include")) + _strings(data.get("files")))
        options = data.get("compilerOptions") if isinstance(data.get("compilerOptions"), dict) else {}
        out.extend(_strings(options.get("rootDir")) + _strings(options.get("rootDirs")))
    return out  # "src/**/*" protects src as it is: anything inside a folder counts


def _jsonc(text: str) -> object:
    """JSON with comments and trailing commas (tsconfig)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            i = text.find("\n", i) if "\n" in text[i:] else n
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    try:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))
    except ValueError:
        return None


# --------------------------------------------------------------------------- pytest

def _pytest_testpaths(config: Path) -> list[str]:
    text = _read(config)
    if not text:
        return []
    if config.name == "pyproject.toml":
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        value = data.get("tool", {}).get("pytest", {}).get("ini_options", {}).get("testpaths")
        return _strings(value)
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    section = "tool:pytest" if config.name == "setup.cfg" else "pytest"
    if not parser.has_option(section, "testpaths"):
        return []
    return parser.get(section, "testpaths").split()


# --------------------------------------------------------------------------- helpers

def _add_dir(root: Path, base: Path, path: str, why: str, dirs: dict) -> None:
    p = _norm(path)
    if p and (base / p).is_dir() and _is_within((base / p).resolve(), root):
        dirs.setdefault(_join(base, root, p), why)


def _find(root: Path, names: set[str]) -> list[Path]:
    from quantumpatch_engine.scanner.engine import (
        SKIP_DIRS,  # engine imports this module
    )

    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        out.extend(Path(dirpath) / f for f in sorted(filenames) if f in names)
        if len(out) >= _MAX_PACKAGES:
            break
    return out


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > _MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _norm(path: str) -> str:
    """'./tap/', 'tap' -> 'tap'; '.' and '' -> ''."""
    parts = [p for p in path.replace("\\", "/").split("/") if p not in {"", "."}]
    return "/".join(parts)


def _join(base: Path, root: Path, rel: str) -> str:
    return _norm((base / rel).relative_to(root).as_posix()) if base != root else _norm(rel)


def _rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


def _is_within(p: Path, root: Path) -> bool:
    try:
        p.relative_to(root)
        return True
    except ValueError:
        return False
