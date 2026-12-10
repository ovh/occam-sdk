"""AGENTS.md is held to the code: an agent copies what it reads there.

Every ``occam.*`` name it cites resolves, every ``from occam... import``
imports, every method it names exists on ``OccamClient`` with the keywords it
uses, every command it names is a console script (and every subcommand one of
its subcommands), every chapter it links exists, every Python block compiles,
and the two offline recipes run.
"""

from __future__ import annotations

import contextlib
import importlib
import inspect
import io
import pathlib
import re
import subprocess
import sys
import tomllib

import pytest

import occam
from occam.client import OccamClient

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEXT = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
BLOCKS = re.findall(r"```(\w*)\n(.*?)```", TEXT, re.S)
PYTHON = [b for lang, b in BLOCKS if lang == "python"]
SHELL = [b for lang, b in BLOCKS if lang == "bash"]


def section(title: str) -> str:
    start = TEXT.index(title)
    nxt = TEXT.find("\n## ", start + len(title))
    return TEXT[start:nxt if nxt > 0 else len(TEXT)]


def resolve(dotted: str) -> object:
    parts = dotted.split(".")
    obj: object = importlib.import_module(parts[0])
    path = parts[0]
    for p in parts[1:]:
        path += "." + p
        if hasattr(obj, p):
            obj = getattr(obj, p)
        else:
            obj = importlib.import_module(path)
    return obj


def test_every_python_block_compiles() -> None:
    assert len(PYTHON) >= 6
    for i, block in enumerate(PYTHON):
        compile(block, f"AGENTS.md python block {i}", "exec")


def test_every_occam_name_resolves() -> None:
    names = set(re.findall(r"\boccam(?:\.[A-Za-z_][A-Za-z0-9_]*)+", TEXT))
    assert "occam.verify_result" in names and "occam.signer_evidence.verify_signer_evidence" in names
    missing = []
    for n in sorted(names):
        try:
            resolve(n)
        except (ImportError, AttributeError):
            missing.append(n)
    assert not missing, missing


def test_every_import_imports() -> None:
    found = re.findall(r"^from (occam[\w.]*) import ([\w, ]+)$", "\n".join(PYTHON), re.M)
    assert found
    for mod, names in found:
        m = importlib.import_module(mod)
        for n in (x.strip() for x in names.split(",")):
            assert hasattr(m, n) or importlib.util.find_spec(f"{mod}.{n}"), f"from {mod} import {n}"


def test_every_client_method_named_exists() -> None:
    code_calls = set(re.findall(r"\bclient\.([a-z_]+)\(", "\n".join(PYTHON)))
    listed = set()
    for title in ("The client's read-only methods", "## 5. Actions that wait"):
        part = TEXT[TEXT.index(title):]
        part = part[:part.index("\n\n", 10) if title.startswith("The") else part.index("\n## ", 5)]
        listed |= {t for t in re.findall(r"`([a-z][a-z_]+)(?:\([^`]*\))?`", part)
                   if "_" in t and not t.startswith("occam")}
    assert {"revoke_enclave", "purge_tenant", "list_enclaves", "check_setup"} <= code_calls | listed
    missing = sorted(n for n in code_calls | listed if not hasattr(OccamClient, n))
    assert not missing, missing


@pytest.mark.parametrize(("method", "keywords"), [
    ("__init__", ("client_id", "client_secret", "retries", "rate_limited_waits", "timeout", "ca_cert")),
    ("list_enclaves", ("status",)),
    ("list_attestations", ("status", "latest")),
    ("put_secret", ("is_share", "acknowledge_operator_access")),
    ("create_policy", ("acknowledge_unsigned",)),
])
def test_the_keywords_it_uses_exist(method: str, keywords: tuple[str, ...]) -> None:
    params = inspect.signature(getattr(OccamClient, method)).parameters
    for k in keywords:
        assert k in params, f"{method}({k}=)"
        assert k in TEXT


def test_the_verify_options_it_uses_exist() -> None:
    params = inspect.signature(occam.VerifyOptions).parameters
    for k in ("issuer", "audience", "expected_nonce", "allow_failed"):
        assert k in params and k in TEXT


def test_every_command_is_a_console_script() -> None:
    scripts = set(tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"])
    named = set(re.findall(r"\b(occam-[a-z][a-z-]*[a-z])\b", TEXT)) - {"occam-agent", "occam-sdk"}
    named = {n for n in named if not n.startswith("occam-sdk")}
    assert {"occam-doctor", "occam-image", "occam-ci-proxy", "occam-host"} <= named
    assert named <= scripts, sorted(named - scripts)


@pytest.mark.parametrize(("module", "command"), [
    ("occam.image", "occam-image"), ("occam.host", "occam-host"), ("occam.dp_bundle", "occam-dp-bundle"),
    ("occam.secret_cli", "occam-secret"),
])
def test_every_subcommand_exists(module: str, command: str) -> None:
    subs = set(re.findall(rf"\b{command} ([a-z][a-z-]+)\b", TEXT)) - {"command"}
    if not subs:
        return
    out = subprocess.run([sys.executable, "-m", module, "--help"], capture_output=True, text=True, timeout=60).stdout
    choices = set(re.search(r"\{([a-z,-]+)\}", out).group(1).split(","))
    assert subs <= choices, (command, sorted(subs - choices))


def _scripts() -> dict[str, str]:
    ep = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    return {name: target.split(":")[0] for name, target in ep.items()}


def _help(module: str, sub: tuple[str, ...]) -> str:
    return subprocess.run([sys.executable, "-m", module, *sub, "--help"], capture_output=True, text=True,
                          timeout=60).stdout


def _command_lines() -> list[list[str]]:
    """Each command line of the bash blocks and of the inline code, continuations joined, as tokens."""
    text = "\n".join(SHELL).replace("\\\n", " ")
    lines = [ln.split("#", 1)[0] for ln in text.splitlines()]
    lines += re.findall(r"`(occam-[a-z-]+ [^`]*)`", TEXT)
    return [ln.split() for ln in lines if ln.strip().startswith("occam-")]


def test_every_flag_it_gives_exists() -> None:
    scripts = _scripts()
    seen = 0
    for tokens in _command_lines():
        module = scripts.get(tokens[0])
        if module is None:
            continue
        top = _help(module, ())
        m = re.search(r"\{([a-z,-]+)\}", top)
        sub = (tokens[1],) if m and len(tokens) > 1 and tokens[1] in m.group(1).split(",") else ()
        text = _help(module, sub)
        for flag in (t.split("=", 1)[0] for t in tokens if t.startswith("--")):
            seen += 1
            assert re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", text), (tokens[0], *sub, flag)
    assert seen >= 30, seen


def test_every_chapter_it_links_exists() -> None:
    pages = set(re.findall(r"https://github\.com/ovh/occam-sdk/blob/main/docs/sdk-python/([\w.-]+\.md)", TEXT))
    assert len(pages) >= 14
    base = ROOT / "docs" / "sdk-python"     # the guide, where the public tree carries it
    if not base.is_dir():
        pytest.skip("no copy of the guide beside the tests")
    assert not sorted(p for p in pages if not (base / p).is_file())


def test_no_example_carries_a_secret_or_disables_tls() -> None:
    code = "\n".join(PYTHON + SHELL)
    for bad in ("verify_tls=False", "--insecure", "allow_http=True", "http://", "BEGIN PRIVATE KEY"):
        assert bad not in code, bad


def _run(block: str) -> str:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(block, "AGENTS.md", "exec"), {"__name__": "agents_md"})  # noqa: S102 - the file's own recipe
    return out.getvalue()


def test_the_offline_recipe_runs() -> None:
    block = next(b for b in PYTHON if "testing.load_vectors()" in b)
    out = _run(block)
    assert "AMD report verified:" in out and "result verified: SEV_SNP pass" in out
    assert "forged result refused:" in out


def test_the_stub_recipe_runs() -> None:
    block = next(b for b in PYTHON if "StubControlPlane()" in b)
    assert _run(block).strip().startswith("[")
