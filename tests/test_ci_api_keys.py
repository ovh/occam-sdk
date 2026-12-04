"""occam.ci_api_keys held to the gateway's fixture.

``vectors/ci_api_keys.json`` is written by
the service's vector generator with hashlib alone; the gateway's
``api_keys.rs`` reads the same file. A list this module writes is one the
gateway reads, and one the gateway refuses this module refuses.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import ci_api_keys  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads((VECTOR_DIR / "ci_api_keys.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("entry", FIXTURE["keys"], ids=lambda e: e["key"][:20])
def test_the_fingerprint_is_the_fixtures(entry):
    assert ci_api_keys.fingerprint(entry["key"]) == entry["fingerprint"]


@pytest.mark.parametrize("entry", FIXTURE["lists_accepted"], ids=lambda e: e["name"])
def test_an_accepted_list_reads_as_the_gateway_reads_it(entry):
    assert ci_api_keys.parse_list(entry["text"].encode("utf-8")) == entry["fingerprints"]


@pytest.mark.parametrize("entry", FIXTURE["lists_refused"], ids=lambda e: e["name"])
def test_a_refused_list_is_refused_whole(entry):
    with pytest.raises(ci_api_keys.ApiKeyListError):
        ci_api_keys.parse_list(entry["text"].encode("utf-8"))


def test_the_list_bounds():
    line = b"a" * 64 + b"\n"
    assert len(ci_api_keys.parse_list(line * ci_api_keys.MAX_KEYS)) == ci_api_keys.MAX_KEYS
    with pytest.raises(ci_api_keys.ApiKeyListError):
        ci_api_keys.parse_list(line * (ci_api_keys.MAX_KEYS + 1))
    with pytest.raises(ci_api_keys.ApiKeyListError):
        ci_api_keys.parse_list(b"#" * (ci_api_keys.MAX_LIST_BYTES + 1))
    with pytest.raises(ci_api_keys.ApiKeyListError):
        ci_api_keys.parse_list(b"\xff\n")


def test_a_written_list_is_read_back_and_carries_no_key():
    keys = [ci_api_keys.new_key() for _ in range(3)]
    text = ci_api_keys.render_list([ci_api_keys.fingerprint(k) for k in keys], comment="team A")
    assert ci_api_keys.parse_list(text) == [ci_api_keys.fingerprint(k) for k in keys]
    assert all(k.encode() not in text for k in keys)
    assert ci_api_keys.render_list([]) == b""


def test_a_new_key_is_one_the_gateway_reads():
    key = ci_api_keys.new_key()
    assert key.startswith("occam-ci-") and len(key) == 9 + 43
    assert key != ci_api_keys.new_key()


@pytest.mark.parametrize("bad", ["", "a b", "k" * 513, "clé"])
def test_a_key_the_gateway_would_not_read_is_refused(bad):
    with pytest.raises(ci_api_keys.ApiKeyListError):
        ci_api_keys.fingerprint(bad)


def test_the_command_line_appends_a_fingerprint_and_prints_the_key_once(tmp_path, capsys):
    lst = tmp_path / "keys.txt"
    assert ci_api_keys.main(["new", "--list", str(lst), "--label", "laptop"]) == 0
    key = capsys.readouterr().out.strip()
    assert ci_api_keys.main(["new", "--list", str(lst)]) == 0
    key2 = capsys.readouterr().out.strip()
    assert ci_api_keys.parse_list(lst.read_bytes()) == [ci_api_keys.fingerprint(key), ci_api_keys.fingerprint(key2)]
    assert key.encode() not in lst.read_bytes()
    assert ci_api_keys.main(["check", str(lst)]) == 0
    lst.write_bytes(b"not a list\n")
    assert ci_api_keys.main(["new", "--list", str(lst)]) == 1
    assert lst.read_bytes() == b"not a list\n", "a refused list is left as it was"


def test_a_signed_list_is_the_envelope_an_inference_node_takes(tmp_path, capsys):
    """The list signed by the tenant for one image, as the kind
    ``ci-api-keys``, strictly above the last epoch; a list the gateway would
    refuse, or an empty one, is never signed; the command writes the envelope."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from occam import k8s_secret_signature as kss
    from occam import tenant_signing

    key = ec.generate_private_key(ec.SECP256R1())
    text = ci_api_keys.render_list([ci_api_keys.fingerprint("occam-ci-x")])
    env, epoch = ci_api_keys.sign(key, "0123456789ab", text, last_epoch=10**15, now_ms=5)
    assert epoch == 10**15 + 1
    got = kss.verify(env, "0123456789ab", "ci-api-keys", tenant_signing.signer_thumbprint(key))
    assert (got.payload, got.epoch) == (text, epoch)
    for bad in (b"not hex\n", b""):
        with pytest.raises(ci_api_keys.ApiKeyListError):
            ci_api_keys.sign(key, "0123456789ab", bad)
    pem = tmp_path / "tenant.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    lst = tmp_path / "keys.txt"
    lst.write_bytes(text)
    out = tmp_path / "envelope"
    assert ci_api_keys.main(["sign", str(lst), "--image", "0123456789ab", "--key", str(pem), "--out", str(out)]) == 0
    assert kss.verify(out.read_bytes(), "0123456789ab", "ci-api-keys", tenant_signing.signer_thumbprint(key)).payload == text
    assert ci_api_keys.main(["sign", str(lst), "--image", "NOTANIMAGE", "--key", str(pem), "--out", str(out)]) == 1


def test_an_encrypted_key_without_its_password_is_a_refusal_not_a_traceback(tmp_path, capsys):
    """``sign --key`` on an encrypted key without ``--key-password-file``:
    cryptography raises TypeError, which the command once let through."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    pem = tmp_path / "tenant.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.BestAvailableEncryption(b"pw")))
    lst = tmp_path / "keys.txt"
    lst.write_bytes(ci_api_keys.render_list([ci_api_keys.fingerprint("occam-ci-x")]))
    out = tmp_path / "envelope"
    argv = ["sign", str(lst), "--image", "0123456789ab", "--key", str(pem), "--out", str(out)]
    assert ci_api_keys.main(argv) == 1
    assert "cannot load the tenant key" in capsys.readouterr().err and not out.exists()
    pw = tmp_path / "tenant.pass"
    pw.write_bytes(b"pw" + bytes([10]))
    assert ci_api_keys.main([*argv, "--key-password-file", str(pw)]) == 0 and out.exists()
