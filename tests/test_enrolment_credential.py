"""The enrolment credential, held to the vectors of ``occam_shared::enrolment_credential``.

The vectors were computed on 2026-10-05 by a throwaway script with
``hashlib``, ``struct``, ``base64`` and ``cryptography`` - outside this SDK and
outside the Rust module - and the Rust tests carry the same constants. If the
two halves disagree, a credential the tenant issues stops enrolling.
"""

from __future__ import annotations

import os
import stat
import sys
import time
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import enrolment_credential as ec_mod  # noqa: E402
from occam.tenant_signing import public_sec1, verify_signature  # noqa: E402

CRED_STR = "occam-ec1.0193a5b0-7c1e-7d2f-8a3b-4c5d6e7f8091.AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
CRED_PUB = ("04515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f"
            "4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354")
TENANT = "11111111-2222-4333-8444-555555555555"
CRED_ID = "0193a5b0-7c1e-7d2f-8a3b-4c5d6e7f8091"
TENANT_INPUT = (
    "6f6363616d2f656e726f6c6d656e742d63726564656e7469616c2f65636473612d703235362f7631"
    "00111111112222433384445555555555550193a5b07c1e7d2f8a3b4c5d6e7f809104515c3d6eb9e3"
    "96b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a2"
    "21502bef0d57e08c53b2cc0a56f17d9f9354000000006b36ec80000000010000000220cdcdcdcdcd"
    "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd30abababababababababababab"
    "abababababababababababababababababababababababababababababababababababab"
)
TENANT_PUB = ("041e18532fd4754c02f3041d9c75ceb33b83ffd81ac7ce4fe882ccb1c98bc5896e"
              "a46c311c4e2ff40dd96a3653e6e45445d32dfe486eced75c7a90c6a18881c0a3")
TENANT_SIG = ("3045022034a749edf5ba767485ced08dbcb6f5d644de8261e115be4f6f3271628e09647e"
              "022100be527c534f2ffd042d2df7d80fb508004e311a15ac824e4709000ba495b10b54")
BINDING = "854b54d8f874be3bc0218f5c08c28712b8376f7ebad3e12b9b0cc6fa56ed7dc1"
AUTH_INPUT = ("6f6363616d2f656e726f6c6d656e742d617574682f7631000193a5b07c1e7d2f8a3b4c5d6e7f8091"
              "854b54d8f874be3bc0218f5c08c28712b8376f7ebad3e12b9b0cc6fa56ed7dc1")
AUTH_SIG = ("3045022100d745ee5ee0e76afadd160caaa7b50baaf8273b4300e5f273294c0bd9cf64a7ba"
            "022035a887b866e5d996f14d0eab242fb338d4912c51b081a190de4703eded16abc6")
EXPIRES = 1_798_761_600


def test_the_credential_string_parses_to_the_vectors_key():
    cid, key = ec_mod.parse(CRED_STR)
    assert str(cid) == CRED_ID
    assert public_sec1(key).hex() == CRED_PUB
    assert ec_mod.public_key_of(CRED_STR + "\n").hex() == CRED_PUB
    # And back: the format is the one the parser reads.
    assert ec_mod.format_credential(cid, key) == CRED_STR


@pytest.mark.parametrize("bad", [
    "",
    "occam-ec1",
    CRED_STR.replace("occam-ec1", "occam-ec2"),
    CRED_STR.replace("0193a5b0", "0193A5B0"),
    CRED_STR + "=",
    CRED_STR[:-3],
    CRED_STR + ".x",
    f"occam-ec1.{CRED_ID}." + "A" * 43,          # the scalar zero
    f"occam-ec1.{{{CRED_ID}}}." + CRED_STR.rsplit(".", 1)[1],  # braces
])
def test_a_malformed_credential_string_is_refused(bad):
    with pytest.raises(ValueError):
        ec_mod.parse(bad)


def test_the_tenant_signing_input_is_the_vectors():
    # In the opposite order, with a duplicate: a set.
    got = ec_mod.tenant_signing_input(TENANT, CRED_ID, CRED_PUB, EXPIRES, 1, ["ab" * 48, "cd" * 32, "ab" * 48])
    assert got.hex() == TENANT_INPUT
    assert verify_signature(TENANT_PUB, got, TENANT_SIG)


def test_the_authorization_input_and_signature_are_the_vectors():
    got = ec_mod.authorization_input(CRED_ID, bytes.fromhex(BINDING))
    assert got.hex() == AUTH_INPUT
    assert verify_signature(CRED_PUB, got, AUTH_SIG)
    # Signed here too, it verifies the same way: what the agent sends.
    _cid, key = ec_mod.parse(CRED_STR)
    sig = key.sign(got, ec.ECDSA(hashes.SHA256()))
    assert verify_signature(CRED_PUB, got, sig)


def test_zero_max_nodes_and_a_short_binding_are_refused():
    with pytest.raises(ValueError):
        ec_mod.tenant_signing_input(TENANT, CRED_ID, CRED_PUB, 1, 0, [])
    with pytest.raises(ValueError):
        ec_mod.authorization_input(CRED_ID, b"\x00" * 31)


def test_an_issued_credential_registers_its_public_key_and_signs_it():
    tenant_key = ec.derive_private_key(int.from_bytes(bytes([7]) * 32, "big"), ec.SECP256R1())
    issued = ec_mod.issue(TENANT, lifetime_secs=3600, max_nodes=1, measurements=["AB" * 48],
                          label="lab", tenant_key=tenant_key)
    body = issued.request
    assert set(body) == {"id", "public_key", "label", "expires_at", "measurements", "max_nodes", "tenant_signature"}
    assert body["public_key"] == issued.public_key.hex() == ec_mod.public_key_of(issued.credential).hex()
    assert body["measurements"] == ["ab" * 48], "lowercase hex, as the service prints it"
    assert issued.credential not in str(body), "the request carries the secret"
    msg = ec_mod.tenant_signing_input(TENANT, body["id"], issued.public_key, issued.expires_at, 1, ["ab" * 48])
    assert verify_signature(TENANT_PUB, msg, body["tenant_signature"])
    # The expiry the service reads (RFC 3339) is the one signed.
    assert time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(issued.expires_at)) == body["expires_at"]
    assert issued.meta() == {"credential_id": body["id"], "expires_at": str(issued.expires_at),
                             "measurement": "ab" * 48, "tenant_id": TENANT,
                             "public_key": issued.public_key.hex(), "max_nodes": "1",
                             "measurements": "ab" * 48}


def test_an_issue_without_an_expiry_or_beyond_a_year_is_refused():
    with pytest.raises(ValueError):
        ec_mod.issue(TENANT)
    with pytest.raises(ValueError):
        ec_mod.issue(TENANT, lifetime_secs=ec_mod.MAX_LIFETIME_SECS + 3600)
    unsigned = ec_mod.issue(TENANT, lifetime_secs=60)
    assert "tenant_signature" not in unsigned.request and "max_nodes" not in unsigned.request


def test_the_credential_file_is_written_0600_with_its_sidecar(tmp_path):
    issued = ec_mod.issue(TENANT, lifetime_secs=60, max_nodes=1, measurements=["cd" * 48])
    path = tmp_path / "lab.credential"
    ec_mod.write_credential_file(path, issued)
    assert path.read_text(encoding="utf-8").strip() == issued.credential
    assert ec_mod.parse(path.read_text(encoding="utf-8"))[0] == issued.credential_id
    meta = dict(line.split("=", 1) for line in (tmp_path / "lab.credential.meta").read_text().splitlines())
    assert meta == {"credential_id": str(issued.credential_id), "expires_at": str(issued.expires_at),
                    "measurement": "cd" * 48, "tenant_id": TENANT, "public_key": issued.public_key.hex(),
                    "max_nodes": "1", "measurements": "cd" * 48}
    assert ec_mod.read_meta(path) == meta == ec_mod.read_meta(str(path) + ".meta")
    assert not (tmp_path / "lab.credential.new").exists() and not (tmp_path / "lab.credential.meta.new").exists()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_re_signing_is_the_same_input_under_the_new_key_from_the_sidecar(tmp_path):
    # Review of 2026-10-05: after a key rotation the tenant re-signs each
    # credential under its new key, from its own sidecar.
    old_key = ec.derive_private_key(int.from_bytes(bytes([7]) * 32, "big"), ec.SECP256R1())
    new_key = ec.derive_private_key(int.from_bytes(bytes([9]) * 32, "big"), ec.SECP256R1())
    issued = ec_mod.issue(TENANT, lifetime_secs=3600, max_nodes=None, measurements=["ab" * 48, "cd" * 32],
                          tenant_key=old_key)
    path = tmp_path / "disk.credential"
    ec_mod.write_credential_file(path, issued)
    meta = ec_mod.read_meta(path)
    sig = ec_mod.resign_signature(meta, new_key)
    msg = ec_mod.tenant_signing_input(TENANT, issued.credential_id, issued.public_key, issued.expires_at,
                                      None, ["ab" * 48, "cd" * 32])
    new_pub = ec_mod.public_sec1(new_key)
    assert verify_signature(new_pub, msg, sig.hex()), "the re-signing is not the registration's input"
    assert msg == ec_mod.tenant_signing_input(TENANT, issued.credential_id, issued.public_key,
                                              issued.expires_at, None, ["cd" * 32, "ab" * 48])
    # A sidecar of the first day (no tenant, key, bound or scope) is refused,
    # never completed from the service's listing.
    with pytest.raises(ValueError, match="lacks"):
        ec_mod.resign_signature({"credential_id": meta["credential_id"], "expires_at": meta["expires_at"]}, new_key)


def test_the_shared_defaults():
    # occam_shared::enrolment_credential: the cutover and the default for a
    # tenant created from 2026-10-05.
    assert ec_mod.DEFAULT_CUTOVER == 1_796_083_200
    assert ec_mod.DEFAULT_ENROLMENT_CREDENTIAL_REQUIRED is True
    assert uuid.UUID(CRED_ID).bytes.hex() in AUTH_INPUT
