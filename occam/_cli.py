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
from typing import Iterator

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


def require_client_id(parser: argparse.ArgumentParser) -> None:
    """``--client-id``, required: the OAuth client your operator gave you."""
    parser.add_argument("--client-id", required=True, metavar="CLIENT_ID",
                        help="the OAuth client your operator gave you (occam-<customer>), the one of your "
                             "client secret; required")
