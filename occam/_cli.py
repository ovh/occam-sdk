"""What every console script of the SDK has in common: ``--version``, a fixed
program name, a full description, examples under each command. Internal.

:func:`finish` is called by each command's ``main`` on the parser it built,
before it parses: it names the program (``python -m occam.share_releaser``
then shows ``occam-share-releaser``), adds ``--version``, gives each
subcommand the description its ``help`` says, and puts the examples of
:data:`EXAMPLES` under each command, keyed by the command's full path.
"""

from __future__ import annotations

import argparse
import functools
import os
import sys
from typing import Any, Callable, Iterator, TypeVar

from ._cli_examples import EXAMPLES

__all__: list[str] = []


def _subparsers(parser: argparse.ArgumentParser) -> Iterator[tuple[str, argparse.ArgumentParser, str | None]]:
    for action in parser._actions:  # noqa: SLF001 - argparse keeps no public accessor
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            helps = {a.dest: a.help for a in action._choices_actions}  # noqa: SLF001
            for name, sub in action.choices.items():
                yield name, sub, helps.get(name)


def walk(parser: argparse.ArgumentParser, path: str) -> Iterator[tuple[str, argparse.ArgumentParser]]:
    """``(full path, parser)`` for the command and each of its subcommands."""
    yield path, parser
    for name, sub, _help in _subparsers(parser):
        yield from walk(sub, f"{path} {name}")


def _epilog(path: str) -> str | None:
    examples = EXAMPLES.get(path)
    if not examples:
        return None
    return "examples:\n" + "\n".join(f"  {e}" for e in examples)


def _version() -> str:
    from . import __version__

    return __version__


def finish(parser: argparse.ArgumentParser, prog: str, *, description: str | None = None,
           version: str | None = None) -> argparse.ArgumentParser:
    """Name the program ``prog``, add ``--version`` (unless the parser has
    one), and give every command and subcommand its description and its
    examples. Returns ``parser``."""
    old = parser.prog
    parser.prog = prog
    if description is not None:
        parser.description = description
    if not any("--version" in a.option_strings for a in parser._actions):  # noqa: SLF001
        parser.add_argument("--version", action="version",
                            version=f"{prog} {version or _version()}",
                            help="print the version and exit")
    stack = [(prog, parser, None)]
    while stack:
        path, p, help_text = stack.pop()
        if p is not parser and p.prog.startswith(old + " "):
            p.prog = prog + p.prog[len(old):]
        if not (p.description or "").strip() and help_text:
            p.description = help_text[0].upper() + help_text[1:] + ("" if help_text.endswith(".") else ".")
        p.formatter_class = argparse.RawDescriptionHelpFormatter
        epilog = _epilog(path)
        if epilog and not p.epilog:
            p.epilog = epilog
        for name, sub, h in _subparsers(p):
            stack.append((f"{path} {name}", sub, h))
    return parser


#: The environment variables that give ``--cp`` and ``--client-id`` when the
#: command line does not, the way ``OCCAM_CLIENT_SECRET`` gives the secret.
CP_ENV = "OCCAM_CP"
CLIENT_ID_ENV = "OCCAM_CLIENT_ID"

#: The refusal of ``--insecure`` and ``--ca-cert`` given together.
INSECURE_AND_CA_CERT = ("--insecure and --ca-cert: give one or the other. --ca-cert verifies the control "
                        "plane's certificate against your CA; --insecure verifies no certificate (testing only)")

#: The line ``--insecure`` prints on stderr when a command runs with it.
INSECURE_WARNING = ("warning: --insecure: TLS certificates are not verified, the server is not authenticated "
                    "(testing only)")

#: The line ``occam-share-releaser --insecure-jwks`` prints on stderr.
INSECURE_JWKS_WARNING = ("warning: --insecure-jwks: TLS certificates are not verified when the signer evidence "
                         "is fetched, the control plane is not authenticated (testing only)")

#: The exit status of a command interrupted by Ctrl-C (128 + SIGINT).
INTERRUPTED_EXIT = 130


class FromEnv(str):
    """A value an environment variable gave, not the command line: a ``str``
    that remembers the variable's name, so that :func:`say_env_defaults` and a
    refusal can say where it came from. Any ``str`` method returns a plain
    ``str``: read the origin on the value argparse produced."""

    env: str

    def __new__(cls, value: str, env: str) -> FromEnv:
        self = super().__new__(cls, value)
        self.env = env
        return self


def env_default(name: str) -> str | None:
    """The value of the environment variable ``name``, ``None`` when unset or
    empty; a :class:`FromEnv` that names it otherwise."""
    value = os.environ.get(name)
    return FromEnv(value, name) if value else None


def from_env(value: object) -> str | None:
    """The environment variable that gave ``value``, ``None`` when the command line did."""
    return value.env if isinstance(value, FromEnv) else None


def option_source(value: object, option: str) -> str:
    """``option`` (``--cp``), or the variable that gave ``value`` instead: the
    name a refusal of the value gives."""
    return from_env(value) or option


#: What each option taken from the environment is called on stderr.
_ENV_NOTES = (("cp", "control plane"), ("client_id", "client id"))


def say_env_defaults(args: argparse.Namespace) -> None:
    """One line on stderr for each of ``--cp`` and ``--client-id`` the
    environment gave rather than the command line: ``OCCAM_CP`` chooses where a
    client secret is sent and what ``occam-image build`` measures, so it is
    never chosen silently."""
    for attr, what in _ENV_NOTES:
        value = getattr(args, attr, None)
        env = from_env(value)
        if env is not None:
            print(f"{what} from {env}: {value}", file=sys.stderr, flush=True)


def cp_option(parser: Any, *, required: bool = False, help: str = "the control plane, https://<domain>",
              **kwargs: Any) -> None:
    """``--cp``, defaulting to ``OCCAM_CP``: required only when ``required``
    and the variable is not set."""
    default = env_default(CP_ENV)
    parser.add_argument("--cp", required=required and default is None, default=default,
                        help=f"{help} (default: {CP_ENV}{'; required without it' if required else ''})",
                        **kwargs)


def require_client_id(parser: argparse.ArgumentParser) -> None:
    """``--client-id``, required unless ``OCCAM_CLIENT_ID`` gives it: the
    OAuth client your operator gave you."""
    default = env_default(CLIENT_ID_ENV)
    parser.add_argument("--client-id", required=default is None, default=default, metavar="CLIENT_ID",
                        help="the OAuth client your operator gave you (occam-<customer>), the one of your "
                             f"client secret; required (default: {CLIENT_ID_ENV})")


def client_id_option(parser: Any, help: str) -> None:
    """``--client-id``, optional, defaulting to ``OCCAM_CLIENT_ID``."""
    parser.add_argument("--client-id", default=env_default(CLIENT_ID_ENV),
                        help=f"{help} (default: {CLIENT_ID_ENV})")


def warn_insecure(args: argparse.Namespace, flag: str = "insecure", warning: str = INSECURE_WARNING) -> None:
    """One line on stderr when the command runs with ``--insecure`` (or the
    ``flag`` and ``warning`` given). Call it once the command has refused
    ``--insecure`` with ``--ca-cert``: a refused command does not warn first."""
    if getattr(args, flag, False):
        print(warning, file=sys.stderr, flush=True)


F = TypeVar("F", bound=Callable[..., int])


def interruptible(main: F) -> F:
    """A command's ``main``, which exits 130 with ``interrupted`` on stderr on
    Ctrl-C instead of a traceback."""

    @functools.wraps(main)
    def wrapped(*args: Any, **kwargs: Any) -> int:
        try:
            return main(*args, **kwargs)
        except KeyboardInterrupt:
            print("interrupted", file=sys.stderr, flush=True)
            return INTERRUPTED_EXIT

    return wrapped  # type: ignore[return-value]
