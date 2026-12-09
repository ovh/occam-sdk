"""The ``cryptography`` floor, checked when ``occam`` is imported.

Below it the SDK imports and then fails where an older ``cryptography``
reads less: a SEV-SNP proof whose AMD certificate is signed with RSA-PSS was
refused as ``unreadable certificates: ... EncodedDefault ... _trailer_field``
under 41.0.7, which reads as a broken certificate. So the import itself
refuses, naming the version found and the one required.

``MINIMUM`` is the ``cryptography>=`` of ``pyproject.toml``'s
``dependencies``; a test holds the two equal.
"""

from __future__ import annotations

import re
import sys

MINIMUM = "50.0.1"


def version_tuple(text: str) -> tuple[int, ...]:
    """``50.0.1`` gives ``(50, 0, 1)``; a suffix (``rc1``, ``.dev0``) ends the number."""
    parts = []
    for piece in text.split("."):
        digits = re.match(r"\d+", piece)
        if not digits:
            break
        parts.append(int(digits.group(0)))
    return tuple(parts)


def refusal(installed: str, minimum: str = MINIMUM, executable: str | None = None) -> str | None:
    """Why ``occam`` cannot be imported with this ``cryptography``, or None."""
    if version_tuple(installed) >= version_tuple(minimum):
        return None
    where = executable or sys.executable
    return (
        f"ovhcloud-occam requires cryptography>={minimum}, and {where} has cryptography {installed}: "
        f"below it a verification can fail on a valid certificate. Install a conforming one "
        f"(pip install 'cryptography>={minimum}') or run with a virtual environment's Python"
    )


def check() -> None:
    """Raise ImportError when the installed ``cryptography`` is below the floor."""
    import cryptography

    why = refusal(cryptography.__version__)
    if why is not None:
        raise ImportError(why)
