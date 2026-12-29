"""The guides in docs/ must match the tool: every command, option and setting is explained, and none is invented."""

from __future__ import annotations

import re
from pathlib import Path

import click
import pytest
import yaml
from quantumpatch_cli.main import cli
from quantumpatch_engine import load_policy
from quantumpatch_engine.policy import (
    PolicyConfig,
    PolicyGates,
    PolicySuppression,
    Tier2Policy,
    Tier2Runtime,
)

ROOT = Path(__file__).resolve().parents[3]
DOCS = ROOT / "docs"
pytestmark = pytest.mark.skipif(not DOCS.is_dir(), reason="docs/ is only in the repository")
GUIDES = ["README.md", "deploy/README.md", "packages/cli/README.md", "packages/mcp/README.md",
          *(f"docs/{n}.md" for n in ("README", "cli", "results", "policy", "ci", "web-app"))]


def options(command: click.Command) -> set[str]:
    return {o for p in command.params if isinstance(p, click.Option) for o in (*p.opts, *p.secondary_opts)}


def test_the_command_reference_is_complete_and_true() -> None:
    reference = (DOCS / "cli.md").read_text(encoding="utf-8").split("## Every option", 1)[1].split("## When something", 1)[0]
    sections = dict(re.findall(r"### `quantumpatch (\S+)[^`]*`\n(.*?)(?=\n### |\Z)", reference, re.DOTALL))
    assert sections.keys() == cli.commands.keys()
    for name, command in cli.commands.items():
        assert set(re.findall(r"--[a-z][a-z0-9-]+", sections[name])) == options(command), name


@pytest.mark.parametrize("guide", GUIDES)
def test_commands_in_the_guides_exist(guide: str) -> None:
    text = (ROOT / guide).read_text(encoding="utf-8")
    known = {f"--{o.lstrip('-')}" for c in cli.commands.values() for o in options(c)} | {"--help", "--version"}
    for name, rest in re.findall(r"(?:^|[`\s])quantumpatch ([a-z-]+)([^\n`|#]*)", text, re.MULTILINE):
        if name in cli.commands:
            assert set(re.findall(r"--[a-z][a-z0-9-]+", rest)) <= options(cli.commands[name]), (name, rest)
    for flag in re.findall(r"`(--[a-z][a-z0-9-]+)", text) if guide.startswith("docs/") else []:
        assert flag in known, flag


def test_every_setting_is_explained_and_every_example_is_valid(tmp_path: Path) -> None:
    text = (DOCS / "policy.md").read_text(encoding="utf-8")
    for model in (PolicyConfig, PolicyGates, PolicySuppression, Tier2Policy, Tier2Runtime):
        for field in model.model_fields:
            assert re.search(rf"\b{field}\b", text), f"{model.__name__}.{field} isn't explained"
    examples = re.findall(r"```yaml\n(.*?)```", text, re.DOTALL)
    assert len(examples) >= 6
    for example in examples:
        (tmp_path / "quantumpatch.yaml").write_text(example, encoding="utf-8")
        policy = load_policy(tmp_path)
        assert set(yaml.safe_load(example)) <= set(PolicyConfig.model_fields), example      # no misspelt setting
        assert policy != PolicyConfig() or "NIST_PQC" in example, example


@pytest.mark.parametrize("guide", GUIDES)
def test_links_lead_somewhere(guide: str) -> None:
    here = ROOT / guide
    own = "https://github.com/Abbas-coding/quantumpatch/blob/main/"

    def anchors(path: Path) -> set[str]:
        heads = re.findall(r"^#+ (.+)$", re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.DOTALL), re.MULTILINE)
        return {re.sub(r"[^\w\- ]", "", h.lower()).strip().replace(" ", "-") for h in heads}

    for link in re.findall(r"\]\(([^)\s]+)\)", here.read_text(encoding="utf-8")):
        if link.startswith(own):
            target, base = link.removeprefix(own), ROOT
        elif link.startswith(("http://", "https://")):
            continue
        else:
            target, base = link, here.parent
        path, _, anchor = target.partition("#")
        file = (base / path).resolve() if path else here
        assert file.exists(), link
        assert not anchor or anchor in anchors(file), link
    if guide in ("packages/cli/README.md", "packages/mcp/README.md"):        # shown on PyPI, where relative links break
        assert not [x for x in re.findall(r"\]\(([^)\s]+)\)", here.read_text(encoding="utf-8")) if not x.startswith(("http", "#"))]
