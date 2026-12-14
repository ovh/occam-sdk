"""``occam-share-releaser`` (:mod:`occam.share_releaser`) and a control plane under a private CA.

Its token checks, nonces and wrapping are tested by
the source repository's end-to-end releaser checks;
this file holds what the SDK suite owes ``--ca-cert`` (a
private CA): the signer evidence fetched over TLS verified against the CA
given, ``--insecure-jwks`` and ``--ca-cert`` refused together, and an
unreadable CA named before anything is fetched or read.
"""

from __future__ import annotations

import argparse
import copy
import errno
import json
import re
import socket
import sys
import types
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import share_releaser as sr  # noqa: E402

import tls_helpers  # noqa: E402 - tests/ is on sys.path under pytest

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

DP = "cd" * 48
KID = "k" * 43


class Evidence(BaseHTTPRequestHandler):
    """``/.well-known/signer-evidence``: a JWK the offline signer below trusts, every path asked recorded."""

    hits: list = []

    def log_message(self, *_a):
        pass

    def do_GET(self):  # noqa: N802
        Evidence.hits.append(self.path)
        body = json.dumps({"jwk": {"kty": "EC", "crv": "P-256", "kid": KID}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class OfflineTee(sr.TeeSigner):
    """The real fetch, over the real TLS context; the AMD check stood in for (no real report binds a key here)."""

    def _verify(self, evidence):
        jwk = json.loads(evidence)["jwk"]
        return types.SimpleNamespace(kid=jwk["kid"], jwk=jwk, report=types.SimpleNamespace(measurement=b"\x00"))


@pytest.fixture
def private_cp(tmp_path):
    """The evidence behind TLS, its certificate issued by a private CA: ``(evidence URL, ca.pem)``."""
    ca, cert, key = tls_helpers.private_ca_files(tmp_path)
    Evidence.hits = []
    with tls_helpers.https_server(Evidence, cert, key) as url:
        yield url + "/.well-known/signer-evidence", ca


def test_the_evidence_is_fetched_through_the_ca_given(private_cp):
    url, ca = private_cp
    with pytest.raises(SystemExit, match="does not verify: .*CERTIFICATE_VERIFY_FAILED"):
        OfflineTee(url, [DP], False)
    assert Evidence.hits == [], "the system's trust store does not hold a private CA: nothing was asked"
    tee = OfflineTee(url, [DP], False, cafile=str(ca))
    assert list(tee.keys) == [KID] and Evidence.hits == ["/.well-known/signer-evidence"]


def test_insecure_jwks_and_ca_cert_are_one_or_the_other(tmp_path):
    # Refused before a share is read: the share file does not exist.
    argv = ["--signer-evidence", "https://cp.example/.well-known/signer-evidence", "--decision-plane-measurement", DP,
            "--audience", "https://cp.example/api", "--share", f"disk={tmp_path / 'no-such-share'}",
            "--insecure-jwks", "--ca-cert", str(tmp_path / "ca.pem")]
    with pytest.raises(SystemExit, match="--insecure-jwks and --ca-cert: give one or the other"):
        sr.main(argv)
    with pytest.raises(SystemExit, match="one or the other"):
        sr.TeeSigner("https://cp.example/.well-known/signer-evidence", [DP], True, cafile=str(tmp_path / "ca.pem"))


def test_an_unreadable_ca_is_named_before_anything_is_fetched(private_cp, tmp_path):
    url, _ca = private_cp
    bad = tmp_path / "not-a-ca.pem"
    bad.write_text("not a certificate\n", encoding="utf-8")
    for path in (tmp_path / "missing.pem", bad):
        with pytest.raises(SystemExit, match=re.escape(f"--ca-cert {path}: not a readable PEM CA certificate")):
            OfflineTee(url, [DP], False, cafile=str(path))
    assert Evidence.hits == []


def test_the_command_line_hands_the_ca_to_its_signer(tmp_path, monkeypatch, capsys):
    share = tmp_path / "disk.kept"
    share.write_text("c2hhcmU\n", encoding="utf-8")
    got = {}

    def fake_tee(url, measurements, insecure, cafile=None, statements=None, dp_snp_tcb=None):
        got.update(url=url, insecure=insecure, cafile=cafile)
        return types.SimpleNamespace(keys={KID: {}})

    monkeypatch.setattr(sr, "TeeSigner", fake_tee)
    monkeypatch.setattr(sr, "releaser_server", lambda addr, handler: types.SimpleNamespace(serve_forever=lambda: None))
    sr.main(["--signer-evidence", "https://cp.example/.well-known/signer-evidence", "--decision-plane-measurement", DP,
             "--audience", "https://cp.example/api", "--share", f"disk={share}", "--ca-cert", "/etc/occam/cp-ca.pem"])
    assert got == {"url": "https://cp.example/.well-known/signer-evidence", "insecure": False,
                   "cafile": "/etc/occam/cp-ca.pem"}
    assert "the control plane's certificate verified against the CA in /etc/occam/cp-ca.pem" in capsys.readouterr().err


COMPOSITE = json.loads(json.loads(
    (VECTOR_DIR / "composite_result_v3.json").read_text(encoding="utf-8"))["payload"])


def test_gpu_refusal_names_the_rule():
    # --require-gpu applies occam.verify.require_gpu to
    # the verified claims; the fixture's composite result carries two GPUs.
    assert sr.gpu_refusal(COMPOSITE, 2, []) is None
    assert sr.gpu_refusal(COMPOSITE, 2, ["GB100"]) is None
    assert "fewer than the 3" in sr.gpu_refusal(COMPOSITE, 3, [])
    assert "hwmodel 'GB100'" in sr.gpu_refusal(COMPOSITE, 1, ["B300"])
    cpu = dict(COMPOSITE, tee_type="SEV_SNP", gpu_claims=None)
    assert "not a composite type" in sr.gpu_refusal(cpu, 1, [])


def test_the_gpu_options_say_something_or_are_refused_before_anything_is_fetched(tmp_path, monkeypatch):
    share = tmp_path / "w.kept"
    share.write_text("c2hhcmU\n", encoding="utf-8")
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: pytest.fail("evidence fetched"))
    base = ["--signer-evidence", "https://cp.example/.well-known/signer-evidence", "--decision-plane-measurement", DP,
            "--audience", "https://cp.example/api", "--share", f"w={share}"]
    for extra, why in ((["--gpu-hwmodel", "GB100"], "--gpu-hwmodel needs --require-gpu"),
                       (["--gpu-share", "w"], "--gpu-share needs --require-gpu"),
                       (["--require-gpu", "2", "--gpu-share", "x"], "--gpu-share x names no --share")):
        with pytest.raises(SystemExit, match=re.escape(why)):
            sr.main(base + extra)


def test_snp_tcb_refusal_names_the_rule():
    # GitHub issue #7: --min-snp-tcb applies occam.verify.require_snp_tcb to
    # the verified claims; the fixture's committed level is 9,0,23,71 (fmc 0).
    assert sr.snp_tcb_refusal(COMPOSITE, sr.snp_tcb_floor_arg("9,0,23,71")) is None
    why = sr.snp_tcb_refusal(COMPOSITE, sr.snp_tcb_floor_arg("9,0,24,71"))
    assert "--min-snp-tcb" in why and "committed.snp is 23, below the 24" in why
    # A TDX result is not held to it; a result of no type is.
    assert sr.snp_tcb_refusal(dict(COMPOSITE, tee_type="TDX"), sr.snp_tcb_floor_arg("9,0,24,71")) is None
    assert sr.snp_tcb_refusal(dict(COMPOSITE, tee_type="TDX_WITH_NVIDIA_GPU"), sr.snp_tcb_floor_arg("255,0,0,0")) is None
    untyped = {k: v for k, v in COMPOSITE.items() if k != "tee_type"}
    assert "not SEV_SNP" in sr.snp_tcb_refusal(untyped, sr.snp_tcb_floor_arg("0,0,0,0"))
    assert sr.snp_tcb_floor_text(sr.snp_tcb_floor_arg(" 0 , 0 , 1 , 71 , 3 ")) == "0,0,1,71,3"


def test_a_floor_per_generation_holds_each_result_to_its_platform():
    # A level per generation, the form of the region's floor; the
    # result is held to the level of the platform it names.
    turin = copy.deepcopy(COMPOSITE)
    turin["cpu_claims"]["tcb_posture"] = {"baseline": None, "level": "lowest_of_committed_launch_signing",
                                          "verdict": "unknown", "advisories": [],
                                          "generation": "Turin", "platform": "Turin"}
    floor = sr.snp_tcb_floor_arg("Turin=9,0,23,71;Siena=0,0,30,0")
    assert sr.snp_tcb_floor_text(floor) == "Turin=9,0,23,71;Siena=0,0,30,0"
    assert sr.snp_tcb_refusal(turin, floor) is None
    why = sr.snp_tcb_refusal(turin, sr.snp_tcb_floor_arg("Turin=9,0,24,71"))
    assert "committed.snp is 23, below the 24" in why
    assert "does not name" in sr.snp_tcb_refusal(turin, sr.snp_tcb_floor_arg("Siena=0,0,30,0"))
    assert "names no SEV-SNP platform" in sr.snp_tcb_refusal(COMPOSITE, floor)
    for bad in ("Venice=0,0,1,1", "Siena=0,0,30,0,1", "Turin=0,0,1,71;Turin=0,0,1,71"):
        with pytest.raises(argparse.ArgumentTypeError):
            sr.snp_tcb_floor_arg(bad)


def test_the_floor_is_in_the_banner_and_a_bad_one_refused_before_fetching(tmp_path, monkeypatch, capsys):
    share = tmp_path / "disk.kept"
    share.write_text("c2hhcmU\n", encoding="utf-8")
    base = ["--signer-evidence", "https://cp.example/.well-known/signer-evidence", "--decision-plane-measurement", DP,
            "--audience", "https://cp.example/api", "--share", f"disk={share}"]
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: types.SimpleNamespace(keys={KID: {}}))
    monkeypatch.setattr(sr, "releaser_server", lambda addr, handler: types.SimpleNamespace(serve_forever=lambda: None))
    sr.main(base + ["--min-snp-tcb", "0,0,6,0"])
    err = capsys.readouterr().err
    assert "requiring a SEV-SNP committed TCB >= 0,0,6,0" in err
    assert "a TDX result is not held to it" in err
    sr.main(base)
    assert "SEV-SNP committed" not in capsys.readouterr().err
    # A malformed floor stops the command line before any evidence is fetched.
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: pytest.fail("evidence fetched"))
    for bad in ("0,0,6", "0,0,6,x", "0,0,256,0", "++0,0,6,0"):
        with pytest.raises(SystemExit):
            sr.main(base + ["--min-snp-tcb", bad])
        assert "bl,tee,snp,ucode" in capsys.readouterr().err


# ── the address bound first, its refusal named (GitHub issue #9) ─────────────


def _base(tmp_path):
    share = tmp_path / "disk.kept"
    share.write_text("c2hhcmU\n", encoding="utf-8")
    return ["--signer-evidence", "https://cp.example/.well-known/signer-evidence", "--decision-plane-measurement", DP,
            "--audience", "https://cp.example/api", "--share", f"disk={share}"]


def test_an_address_this_host_does_not_have_is_refused_before_the_evidence(tmp_path, monkeypatch):
    # A real bind: 192.0.2.1 (RFC 5737 TEST-NET-1) is on no host's interface,
    # as 10.0.2.2 is on none of a TDX host's. The evidence is never fetched.
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: pytest.fail("evidence fetched"))
    with pytest.raises(SystemExit) as e:
        sr.main(_base(tmp_path) + ["--listen", "192.0.2.1:8099"])
    why = str(e.value)
    assert why.startswith("--listen 192.0.2.1:8099: 192.0.2.1 is not an address of this host ("), why
    assert "127.0.0.1:PORT" in why and "10.0.2.2" in why


def test_the_releaser_binds_before_it_fetches_the_evidence(tmp_path, monkeypatch, capsys):
    order = []
    server = types.SimpleNamespace(RequestHandlerClass=BaseHTTPRequestHandler, server_close=lambda: None)

    def fake_server(addr, handler):
        order.append(("bind", addr))
        return server

    def fake_tee(*a, **k):
        order.append("tee")
        return types.SimpleNamespace(keys={KID: {}})

    def serve():
        order.append("serve")
        assert server.RequestHandlerClass is not BaseHTTPRequestHandler, "the handler set before serving"

    server.serve_forever = serve
    monkeypatch.setattr(sr, "releaser_server", fake_server)
    monkeypatch.setattr(sr, "TeeSigner", fake_tee)
    sr.main(_base(tmp_path))
    assert order == [("bind", ("127.0.0.1", 8099)), "tee", "serve"]
    assert "  listening on 127.0.0.1:8099" in capsys.readouterr().err


def test_a_failed_evidence_check_closes_the_listener(tmp_path, monkeypatch):
    closed = []
    monkeypatch.setattr(sr, "releaser_server", lambda addr, handler: types.SimpleNamespace(
        serve_forever=lambda: pytest.fail("served"), server_close=lambda: closed.append(addr)))

    def refused(*a, **k):
        raise SystemExit("signer evidence refused")

    monkeypatch.setattr(sr, "TeeSigner", refused)
    with pytest.raises(SystemExit, match="^signer evidence refused$"):
        sr.main(_base(tmp_path) + ["--listen", "192.168.100.1:8100"])
    assert closed == [("192.168.100.1", 8100)]


@pytest.mark.parametrize("err, want", [
    (OSError(errno.EADDRINUSE, "Address already in use"), "the port is already in use on this host"),
    (OSError(errno.EACCES, "Permission denied"), "a port below 1024 needs privileges"),
    (socket.gaierror(socket.EAI_NONAME, "Name or service not known"), "releaser.invalid does not resolve"),
    (OSError(errno.ENOENT, "something else"), "cannot listen there"),
])
def test_every_bind_failure_is_refused_with_its_cause(tmp_path, monkeypatch, err, want):
    # Every bind failure, not only EADDRNOTAVAIL, goes through listen_refusal,
    # before the evidence is fetched. Faked: HTTPServer sets SO_REUSEADDR and
    # Windows lets two binds of one port succeed, so a real port in use
    # cannot be provoked portably.
    listen = "releaser.invalid:8099"

    def failing_server(addr, handler):
        raise err

    monkeypatch.setattr(sr, "releaser_server", failing_server)
    with pytest.raises(SystemExit) as direct:
        sr.open_listener(listen)
    assert str(direct.value) == sr.listen_refusal(listen, err)
    assert str(direct.value).startswith(f"--listen {listen}: ") and want in str(direct.value)
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: pytest.fail("evidence fetched"))
    with pytest.raises(SystemExit) as through_main:
        sr.main(_base(tmp_path) + ["--listen", listen])
    assert str(through_main.value) == sr.listen_refusal(listen, err)


def test_listen_refusal_names_the_cause():
    L = "127.0.0.1:80"
    cases = [
        (OSError(errno.EADDRINUSE, "Address already in use"), "the port is already in use on this host"),
        (OSError(errno.EACCES, "Permission denied"), "a port below 1024 needs privileges"),
        (socket.gaierror(socket.EAI_NONAME, "Name or service not known"), "127.0.0.1 does not resolve"),
        (OSError(errno.ENOENT, "something else"), "cannot listen there"),
        (OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address"), "127.0.0.1 is not an address of this host"),
    ]
    texts = [sr.listen_refusal(L, err) for err, _ in cases]
    for text, (_err, want) in zip(texts, cases):
        assert text.startswith(f"--listen {L}: ") and want in text, text
    assert len(set(texts)) == len(texts), "one text per cause"
    # A port that is not a number: refused by name, not a bare ValueError.
    for bad in ("127.0.0.1:x", "8099:", "nothing"):
        with pytest.raises(SystemExit, match="ADDRESS:PORT"):
            sr.open_listener(bad)


# ── --customer-keys: whole keys, this releaser the only gate ────────────────


def test_customer_keys_require_the_tenant_the_measurement_and_the_signer_before_anything(tmp_path, monkeypatch):
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: pytest.fail("evidence fetched"))
    monkeypatch.setattr(sr, "open_listener", lambda *a, **k: pytest.fail("listened"))
    meas = ["--measurement", "ab" * 48]
    tenant = ["--tenant", "11111111-2222-3333-4444-555555555555"]
    signer = ["--policy-signer", "A" * 43]
    # The tenant's policy signer too, the last gate a whole key had without it.
    for extra in ([], meas, tenant, meas + tenant, meas + signer, tenant + signer):
        with pytest.raises(SystemExit) as e:
            sr.main(_base(tmp_path) + ["--customer-keys"] + extra)
        assert str(e.value) == sr.CUSTOMER_KEYS_NEED


def test_customer_keys_with_their_gates_start_and_say_so(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: types.SimpleNamespace(keys={KID: {}}))
    monkeypatch.setattr(sr, "releaser_server", lambda addr, handler: types.SimpleNamespace(serve_forever=lambda: None))
    sr.main(_base(tmp_path) + ["--customer-keys", "--measurement", "ab" * 48, "--policy-signer", "A" * 43,
                               "--tenant", "11111111-2222-3333-4444-555555555555"])
    assert "customer keys: each --share is a WHOLE key" in capsys.readouterr().err


# ── the platform's posture against the security bulletins ─────────────────

def _turin(snp, *, claim=True):
    from occam import tcb_posture
    lv = {"fmc": 1, "bl": 3, "tee": 2, "snp": snp, "ucode": 98}
    levels = {"reported": lv, "current": lv, "committed": lv, "launch": lv}
    cpu = {"tee": "SEV_SNP", "snp_tcb": levels}
    if claim:
        cpu["tcb_posture"] = tcb_posture.snp_posture(tcb_posture.packaged_baseline(), "Turin", levels)
    return {"tee_type": "SEV_SNP", "jti": "j", "enclave_id": "e", "cpu_claims": cpu}


def test_posture_refusal_names_the_bulletin_and_what_it_misses():
    assert sr.posture_refusal(_turin(6), [], None) is None
    why = sr.posture_refusal(_turin(6), ["AMD-SB-3059"], None)
    assert "--refuse-advisory" in why and "advisory AMD-SB-3059 is behind, missing snp>=8" in why
    assert sr.posture_refusal(_turin(8), ["AMD-SB-3059"], None) is None
    assert "not current" in sr.posture_refusal(_turin(6), [], "current")
    assert sr.posture_refusal(_turin(8), [], "current") is None
    # A result of a service without the claim names no generation: nothing to judge, refused.
    assert "posture is unknown" in sr.posture_refusal(_turin(6, claim=False), ["AMD-SB-3059"], None)


def test_advisories_text_says_each_bulletin():
    others = ", AMD-SB-3037 met, AMD-SB-3054 met, AMD-SB-3058 met"
    assert sr.advisories_text(_turin(6)) == "AMD-SB-3059 behind (snp>=8)" + others
    assert sr.advisories_text(_turin(8)) == "AMD-SB-3059 met" + others
    lying = _turin(6)
    lying["cpu_claims"]["tcb_posture"] = _turin(8)["cpu_claims"]["tcb_posture"]
    assert sr.advisories_text(lying) == "AMD-SB-3059 behind (snp>=8) [the claim says met]" + others


def test_the_posture_options_are_in_the_banner(tmp_path, monkeypatch, capsys):
    share = tmp_path / "disk.kept"
    share.write_text("c2hhcmU\n", encoding="utf-8")
    base = ["--signer-evidence", "https://cp.example/.well-known/signer-evidence", "--decision-plane-measurement", DP,
            "--audience", "https://cp.example/api", "--share", f"disk={share}"]
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: types.SimpleNamespace(keys={KID: {}}))
    monkeypatch.setattr(sr, "releaser_server", lambda addr, handler: types.SimpleNamespace(serve_forever=lambda: None))
    sr.main(base + ["--refuse-advisory", "AMD-SB-3059", "--refuse-advisory", "INTEL-SA-00615",
                    "--require-posture", "current", "--show-advisories"])
    err = capsys.readouterr().err
    assert "security-bulletin baseline revision" in err
    assert "requiring AMD-SB-3059, INTEL-SA-00615 met, requiring a current posture" in err
    assert "--refuse-advisory INTEL-SA-00615 is not in this SDK's baseline" in err
    sr.main(base)
    assert "security-bulletin" not in capsys.readouterr().err
    with pytest.raises(SystemExit):
        sr.main(base + ["--require-posture", "recent"])


# ── the start banner names the tenant it holds tokens to ──────────────────

def test_the_banner_says_any_tenant_without_tenant_and_warns(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sr, "TeeSigner", lambda *a, **k: types.SimpleNamespace(keys={KID: {}}))
    monkeypatch.setattr(sr, "releaser_server", lambda addr, handler: types.SimpleNamespace(serve_forever=lambda: None))
    sr.main(_base(tmp_path))
    err = capsys.readouterr().err
    assert "this tenant" not in err and "ANY tenant, gets the share" in err
    assert "WARNING: no --tenant given" in err
    tenant = "11111111-2222-3333-4444-555555555555"
    sr.main(_base(tmp_path) + ["--tenant", tenant])
    err = capsys.readouterr().err
    assert f"tenant {tenant}, gets the share" in err and "no --tenant given" not in err


# ── a replayed token costs the control plane nothing ──────────────────────

def test_a_token_whose_nonce_is_not_open_is_refused_before_the_revocation_lookup(tmp_path, monkeypatch, capsys):
    import io
    import argparse

    import test_release_log_retire as trr  # the cached-key helpers, one place

    stm_dir = tmp_path / "statements"
    stm_dir.mkdir()
    (stm_dir / "0.dsse.json").write_text(trr.rs.envelope_text(trr.rs.sign(trr.rel(trr.A, 0), trr.SK)),
                                         encoding="utf-8")
    tee, sk, jwk = trr._cached_tee(monkeypatch, sr.ReleaseStatements(stm_dir, trr.KEYS, log=lambda _x: None), trr.A)
    asked = []
    tee.revocation_refusal = lambda claims: asked.append(claims["jti"]) or "stopped at the revocation lookup"
    nonces = sr.NonceBook()
    args = argparse.Namespace(audience="aud-x", tenant="t-1", measurement=[], policy_signer=None, min_set_epoch=1)
    handler = sr.make_handler({"disk": "c2hhcmU="}, args, tee, nonces)

    def post(nonce):
        body = json.dumps({"name": "disk", "attestation_jwt": trr._mint(sk, jwk["kid"], nonce)}).encode()
        h = handler.__new__(handler)
        h.path, h.headers, h.rfile = "/share", {"Content-Length": str(len(body))}, io.BytesIO(body)
        h._json = lambda code, _obj: None
        capsys.readouterr()
        h.do_POST()
        return capsys.readouterr().err

    assert "not one this releaser issued" in post("N" * 43) and asked == []
    open_nonce = nonces.issue("192.0.2.1")
    assert "stopped at the revocation lookup" in post(open_nonce) and len(asked) == 1
    assert nonces.peek(open_nonce) is None, "a token refused at the revocation lookup spent its nonce"


# ── a slow evidence fetch does not hold the keys' lock ────────────────────

def test_a_slow_evidence_fetch_does_not_hold_up_the_verified_keys():
    import threading
    import time

    started, release = threading.Event(), threading.Event()

    class SlowTee(OfflineTee):
        MIN_GAP = 0
        REFRESH_EVERY = 0
        slow = False

        def _fetch(self, url):
            if self.slow:
                started.set()
                release.wait(10)
            return json.dumps({"jwk": {"kty": "EC", "crv": "P-256", "kid": KID}}).encode()

    tee = SlowTee("https://cp.example/.well-known/signer-evidence", [DP], False)
    tee.slow = True
    t = threading.Thread(target=tee.refresh, args=("Q" * 43,), daemon=True)
    t.start()
    try:
        assert started.wait(5)
        got, t0 = {}, time.monotonic()
        reader = threading.Thread(target=lambda: got.update(tee.jwks), daemon=True)
        reader.start()
        reader.join(2)
        assert got.get("keys") and time.monotonic() - t0 < 2, "the keys waited for an evidence fetch"
    finally:
        release.set()
        t.join(10)
