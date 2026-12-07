"""Every option of every console script says what it takes.

The parsers are reached the way a user reaches them: each console script of
``pyproject.toml`` is called, and ``parse_args`` is intercepted so that the
parser the command built is the one walked (several commands build theirs
inside ``main``). A new option without a ``help`` fails here, naming it.
"""

from __future__ import annotations

import argparse
import importlib
import re
from pathlib import Path

import pytest

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"

# Module commands (``python -m occam.<module>``) the documentation names,
# beside the console scripts.
MODULE_COMMANDS = {
    "python -m occam.ci_api_keys": "occam.ci_api_keys:main",
    "python -m occam.k8s_node": "occam.k8s_node:main",
    "python -m occam.inference_node": "occam.inference_node:main",
}


def console_scripts() -> dict[str, str]:
    text = PYPROJECT.read_text(encoding="utf-8")
    block = text.split("[project.scripts]", 1)[1].split("\n[", 1)[0]
    found = dict(re.findall(r'^([a-z0-9-]+)\s*=\s*"([^"]+)"\s*$', block, flags=re.M))
    assert found, "no console script read from pyproject.toml"
    return found


class _Captured(Exception):
    def __init__(self, parser: argparse.ArgumentParser) -> None:
        super().__init__("parser captured")
        self.parser = parser


def parser_of(target: str, monkeypatch: pytest.MonkeyPatch) -> argparse.ArgumentParser:
    module, func = target.split(":")

    def capture(self, args=None, namespace=None):
        raise _Captured(self)

    # parse_known_args too, for a command that reads its unrecognized words
    # itself (occam-firmware verify); both put back at once, since parse_args
    # calls parse_known_args and a caller parses again with the parser.
    with monkeypatch.context() as m:
        m.setattr(argparse.ArgumentParser, "parse_args", capture)
        m.setattr(argparse.ArgumentParser, "parse_known_args", capture)
        try:
            getattr(importlib.import_module(module), func)([])
        except _Captured as c:
            return c.parser
    raise AssertionError(f"{target} parsed no command line")


def walk(parser: argparse.ArgumentParser, path: str):
    """Yield (command path, action) for every action, subcommands included."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                yield from walk(sub, f"{path} {name}")
        else:
            yield path, action


def undocumented(parser: argparse.ArgumentParser, name: str) -> list[str]:
    missing = []
    for path, action in walk(parser, name):
        if isinstance(action, argparse._HelpAction):
            continue
        if action.help is argparse.SUPPRESS:
            continue
        if not (action.help or "").strip():
            flag = "/".join(action.option_strings) or action.dest
            missing.append(f"{path}: {flag}")
    return missing


ALL = {**console_scripts(), **MODULE_COMMANDS}


def test_the_console_scripts_are_the_ones_expected():
    assert set(console_scripts()) == {
        "occam-image", "occam-credential", "occam-firmware", "occam-share-releaser",
        "occam-k8s-controller", "occam-k8s", "occam-ci-proxy", "occam-dp-bundle",
        "occam-release-log", "occam-host", "occam-agent", "occam-secret", "occam-keys",
        "occam-doctor",
    }


@pytest.mark.parametrize("name", sorted(ALL))
def test_every_option_has_a_help(name, monkeypatch):
    parser = parser_of(ALL[name], monkeypatch)
    missing = undocumented(parser, name)
    assert not missing, f"{len(missing)} option(s) without help:\n" + "\n".join(missing)


def test_the_check_sees_an_option_without_help():
    p = argparse.ArgumentParser(prog="x")
    sub = p.add_subparsers(dest="c")
    s = sub.add_parser("s")
    s.add_argument("--said", help="said")
    s.add_argument("--silent")
    s.add_argument("positional")
    assert undocumented(p, "x") == ["x s: --silent", "x s: positional"]


def test_the_sdks_exceptions_are_occam_errors():
    """One root to catch, :class:`occam.OccamError`; the bases a caller may
    already catch are kept."""
    import inspect
    import pkgutil

    import occam
    from occam import dp_bundle, k8s_secret_signature, release_log, share_releaser
    from occam.errors import OccamError

    for cls in (dp_bundle.BundleError, release_log.FetchAbsent, k8s_secret_signature.SignatureRefused,
                share_releaser.ReleaseLogStateError):
        assert issubclass(cls, OccamError), cls
    assert issubclass(k8s_secret_signature.SignatureRefused, ValueError)
    e = k8s_secret_signature.SignatureRefused("shape", "refused")
    assert (e.code, str(e)) == ("shape", "refused")
    assert str(dp_bundle.BundleError("why")) == "why" and str(release_log.FetchAbsent("u")) == "u"

    # Every exception class a module of the package defines, but k8s_join's:
    # that file's bytes are copied into a node as /usr/lib/occam-k8s/k8s_join.py,
    # where it runs alone on the standard library and cannot import occam.errors.
    outside = []
    for info in pkgutil.iter_modules(occam.__path__):
        if info.ispkg or info.name.startswith("_"):
            continue
        module = importlib.import_module(f"occam.{info.name}")
        for name, cls in vars(module).items():
            if (inspect.isclass(cls) and issubclass(cls, Exception) and cls.__module__ == module.__name__
                    and not issubclass(cls, OccamError)):
                outside.append(f"{info.name}.{name}")
    assert sorted(outside) == ["k8s_join.JoinIncomplete", "k8s_join.JoinRefused", "k8s_join.NetIncomplete",
                               "k8s_join.NetRefused", "k8s_join.ServerUnavailable",
                               # host-audit.sh runs tcb_posture.py as a script, on the standard library alone
                               "tcb_posture.BaselineRefused"]
