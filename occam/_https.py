"""An https GET that stays https, redirects included.

``urllib.request.urlopen`` follows a 30x to any http, https or ftp address:
a reader that checked its first URL was https could then be served the
bytes of a plain http one, or of another host's. :func:`open_https` checks
the first URL and has every redirect refused unless its target is https too
(another https host is followed: an object store may answer with one). What
it fetches is verified by its caller in every case (the release log's
signatures, the launch bundle's digests); this keeps the transport what the
caller asked for. Used by :mod:`occam.release_log` and :mod:`occam.dp_bundle`.
"""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from typing import Any

# Replaced by the tests only, to trust a private CA.
_context_factory = ssl.create_default_context


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to an https address."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if not str(newurl).lower().startswith("https://"):
            raise urllib.error.URLError(f"redirect from {req.full_url} to {newurl} refused: https only")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_https(url: str, timeout: float) -> Any:
    """``url`` opened over https with the system's trust store, every
    redirect held to https. Raises ``ValueError`` for another scheme and
    what ``urlopen`` raises otherwise (a refused redirect as ``URLError``)."""
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError(f"{url}: https only")
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_context_factory()),
                                         HttpsOnlyRedirect())
    return opener.open(url, timeout=timeout)
