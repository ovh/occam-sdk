"""``occam-credential``: the lifetime it reads, and what ``issue`` writes."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import credential_cli, enrolment_credential  # noqa: E402

T = "309a58b4-0000-4000-8000-000000000001"


def test_a_lifetime_is_read_in_days_hours_minutes_or_seconds():
    assert credential_cli.parse_lifetime("30d") == 30 * 86_400
    assert credential_cli.parse_lifetime("12h") == 43_200
    assert credential_cli.parse_lifetime("90m") == 5_400
    assert credential_cli.parse_lifetime("3600s") == 3_600
    for bad in ("30", "1y", "-1d", "d"):
        with pytest.raises(argparse.ArgumentTypeError):
            credential_cli.parse_lifetime(bad)


def test_issue_writes_the_credential_and_its_sidecar(tmp_path, monkeypatch):
    sent = {}

    class FakeClient:
        def __init__(self, *_a, **_k):
            pass

        def issue_enrolment_credential(self, **kw):
            sent.update(kw)
            return enrolment_credential.issue(kw["tenant_id"], lifetime_secs=kw["lifetime_secs"],
                                              max_nodes=kw["max_nodes"], measurements=kw["measurements"])

    monkeypatch.setattr(credential_cli, "OccamClient", FakeClient)
    out = tmp_path / "disk.credential"
    rc = credential_cli.main(["issue", "--cp", "https://cp.invalid", "--client-id", "occam-acme", "--tenant", T, "--expires", "7d",
                              "--max-nodes", "1", "--measurement", "ab" * 48, "--out", str(out)])
    assert rc == 0
    assert sent["lifetime_secs"] == 7 * 86_400 and sent["max_nodes"] == 1 and sent["tenant_key"] is None
    cid, _key = enrolment_credential.parse(out.read_text(encoding="utf-8"))
    meta = (tmp_path / "disk.credential.meta").read_text(encoding="utf-8")
    assert f"credential_id={cid}" in meta and f"measurement={'ab' * 48}" in meta


def test_issue_refuses_no_expiry():
    with pytest.raises(SystemExit):
        credential_cli.main(["issue", "--cp", "https://cp.invalid", "--client-id", "occam-acme", "--tenant", T, "--out", "x"])


def test_renew_issues_the_same_scope_writes_it_then_revokes_the_previous(tmp_path, monkeypatch):
    # A node that reboots after its credential expired
    # enrols no more; renew gives it a successor without a rebuild.
    calls = []

    class FakeClient:
        def __init__(self, *_a, **_k):
            pass

        def issue_enrolment_credential(self, **kw):
            calls.append(("issue", kw))
            return enrolment_credential.issue(kw["tenant_id"], lifetime_secs=kw["lifetime_secs"],
                                              max_nodes=kw["max_nodes"], measurements=kw["measurements"])

        def revoke_enrolment_credential(self, cid, **_k):
            calls.append(("revoke", cid))
            return {}

    path = tmp_path / "disk.credential"
    first = enrolment_credential.issue(T, lifetime_secs=60, max_nodes=1, measurements=["ab" * 48])
    enrolment_credential.write_credential_file(path, first)
    monkeypatch.setattr(credential_cli, "OccamClient", FakeClient)
    rc = credential_cli.main(["renew", "--cp", "https://cp.invalid", "--client-id", "occam-acme", "--credential", str(path), "--expires", "30d"])
    assert rc == 0
    assert [c[0] for c in calls] == ["issue", "revoke"], "revoked before the successor was in place"
    issued = calls[0][1]
    assert issued["tenant_id"] == T and issued["max_nodes"] == 1 and issued["measurements"] == ["ab" * 48]
    assert calls[1][1] == str(first.credential_id)
    cid, _ = enrolment_credential.parse(path.read_text(encoding="utf-8"))
    assert cid != first.credential_id
    assert enrolment_credential.read_meta(path)["credential_id"] == str(cid)


def test_resign_sends_the_sidecars_input_signed_under_the_given_key(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import ec

    from occam.tenant_signing import public_sec1, verify_signature

    sent = {}

    class FakeClient:
        def __init__(self, *_a, **_k):
            pass

        def resign_enrolment_credential(self, cid, sig):
            sent.update(cid=cid, sig=sig)
            return {"id": cid}

    new_key = ec.derive_private_key(int.from_bytes(bytes([9]) * 32, "big"), ec.SECP256R1())
    keyfile = tmp_path / "next.pem"
    from cryptography.hazmat.primitives import serialization
    keyfile.write_bytes(new_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    path = tmp_path / "lab.credential"
    issued = enrolment_credential.issue(T, lifetime_secs=60, max_nodes=1, measurements=["ab" * 48])
    enrolment_credential.write_credential_file(path, issued)
    monkeypatch.setattr(credential_cli, "OccamClient", FakeClient)
    rc = credential_cli.main(["resign", "--cp", "https://cp.invalid", "--client-id", "occam-acme", "--credential", str(path), "--key", str(keyfile)])
    assert rc == 0 and sent["cid"] == str(issued.credential_id)
    msg = enrolment_credential.tenant_signing_input(T, issued.credential_id, issued.public_key, issued.expires_at,
                                                    1, ["ab" * 48])
    assert verify_signature(public_sec1(new_key), msg, sent["sig"].hex())


def test_an_encrypted_key_without_its_password_is_a_refusal_not_a_traceback(tmp_path, monkeypatch, capsys):
    """``issue --key`` on an encrypted key without ``--key-password-file``:
    cryptography raises TypeError, which ``main`` must not let through.
    Nothing is registered: the key is loaded first."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    class NoClient:
        def __init__(self, *_a, **_k):
            raise AssertionError("no client before the key is loaded")

    monkeypatch.setattr(credential_cli, "OccamClient", NoClient)
    key = ec.generate_private_key(ec.SECP256R1())
    pem = tmp_path / "tenant.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.BestAvailableEncryption(b"pw")))
    out = tmp_path / "node.credential"
    rc = credential_cli.main(["issue", "--cp", "https://cp.invalid", "--client-id", "occam-acme", "--tenant", T, "--expires", "1d",
                              "--key", str(pem), "--out", str(out)])
    assert rc == 1 and not out.exists()
    assert "cannot load the tenant key" in capsys.readouterr().err


def test_a_lifetime_above_a_credentials_bound_is_refused_when_the_command_line_is_read(capsys):
    # --expires says "365d at most": a longer duration is refused when the
    # command line is read, before the key is loaded or a request built.
    bound = enrolment_credential.MAX_LIFETIME_SECS
    assert credential_cli.parse_credential_lifetime("365d") == bound == 365 * 86_400
    assert credential_cli.parse_credential_lifetime(f"{bound}s") == bound
    for bad in ("366d", f"{bound + 1}s", "0s", "0d"):
        with pytest.raises(argparse.ArgumentTypeError, match="from 1s to 365d"):
            credential_cli.parse_credential_lifetime(bad)
    for cmd in (["issue", "--tenant", T, "--out", "c"], ["renew", "--credential", "c"]):
        with pytest.raises(SystemExit) as e:
            credential_cli.build_parser().parse_args([*cmd, "--cp", "https://cp.example", "--client-id", "occam-acme", "--expires", "400d"])
        assert e.value.code == 2
        assert "a credential lives from 1s to 365d" in capsys.readouterr().err
    a = credential_cli.build_parser().parse_args(
        ["issue", "--tenant", T, "--out", "c", "--cp", "https://cp.example", "--client-id", "occam-acme", "--expires", "365d"])
    assert a.expires == bound
