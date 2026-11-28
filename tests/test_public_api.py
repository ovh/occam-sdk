"""The shapes the README and the examples spell, held.

``occam.verify`` is the module (``occam.verify.require_gpu``,
``occam.verify.verify``, ``import occam.verify as m``); the function is
exported at the package level as ``occam.verify_result``. Every public
module declares its supported surface in ``__all__``, and every name listed
there exists.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import occam  # noqa: E402

# Modules whose bytes are pinned elsewhere (the image builder's digest, a
# Kubernetes node's root): an `__all__` added to them would move a
# measurement, so they are held to nothing here.
PINNED = {"occam.k8s_join", "occam.tdx_image", "occam.tdx_measurement", "occam.okms_release"}


def test_occam_verify_is_the_module():
    import occam.verify as m
    assert inspect.ismodule(m)
    assert inspect.ismodule(occam.verify)
    assert m is occam.verify
    assert callable(occam.verify.require_gpu)
    assert callable(occam.verify.verify)


def test_verify_result_is_the_modules_function():
    from occam import verify_result
    from occam.verify import verify
    assert verify_result is verify
    assert occam.verify_result is occam.verify.verify


def test_from_occam_import_verify_gives_the_module():
    from occam import verify
    assert inspect.ismodule(verify)


def test_a_bare_import_gives_the_nonce_module_the_guide_spells():
    # `occam.relying_party_nonce.new()` after `import occam` alone, in a fresh
    # interpreter: no other test's import may be what makes it work.
    code = ("import occam\n"
            "n = occam.relying_party_nonce.new()\n"
            "occam.relying_party_nonce.check(n)\n"
            "print(len(n))\n")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False,
                          cwd=str(Path(__file__).resolve().parents[1]))
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "43"


def test_http_is_refused_where_the_readme_says_and_admitted_where_it_says():
    # The Relying Party helpers refuse any http URL, a loopback one included,
    # unless allow_http=True; OccamClient admits http to a loopback address
    # only (a local test server). The README says both.
    from occam.errors import VerificationError

    for helper in (occam.discover, occam.fetch_jwks):
        with pytest.raises(VerificationError, match="not an https URL"):
            helper("http://127.0.0.1:9")
    with pytest.raises(VerificationError, match="not an https URL"):
        occam.check_certificate_revocation("http://127.0.0.1:9", 1)
    occam.OccamClient("http://127.0.0.1:9", client_id="occam-acme", client_secret="s")
    with pytest.raises(Exception, match="https"):
        occam.OccamClient("http://cp.example.net", client_id="occam-acme", client_secret="s")
    readme = Path(__file__).resolve().parents[1] / "README.md"
    if readme.is_file():
        text = " ".join(readme.read_text(encoding="utf-8").split())
        assert "refuse every `http` URL unless you pass `allow_http=True`" in text
        assert "`OccamClient` and the commands admit `http` to a loopback address only" in text


def test_the_package_names_exist():
    for name in occam.__all__:
        assert hasattr(occam, name), name
    assert "verify" not in occam.__all__  # the module, not a function of the package's surface


def _public_modules():
    for info in pkgutil.iter_modules(occam.__path__):
        if not info.name.startswith("_") and not info.ispkg:
            yield "occam." + info.name


@pytest.mark.parametrize("name", sorted(_public_modules()))
def test_every_public_module_declares_its_surface(name):
    if name in PINNED:
        pytest.skip("bytes pinned elsewhere")
    mod = importlib.import_module(name)
    assert isinstance(getattr(mod, "__all__", None), list), f"{name} has no __all__"
    for exported in mod.__all__:
        assert hasattr(mod, exported), f"{name}.__all__ names {exported}, which it lacks"
        assert not exported.startswith("_"), f"{name}.__all__ exports a private name {exported}"


def test_secret_split_keeps_its_base64_helpers_private():
    from occam import secret_split
    assert "b64u" not in secret_split.__all__ and "unb64u" not in secret_split.__all__
