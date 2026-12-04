"""Two findings of a security assessment: release statements that could
not be retired, and decision-plane evidence held to no TCB floor.

Retirement: a statement of the release log could never be retired, so a
releaser following the log accepted every decision-plane build ever logged.
Two mechanisms: the operator's ``retires`` (a signed, logged statement that
withdraws measurements for good), and the reader's own
``--release-log-min-index`` (kept in the state, only forward) and
``--max-statement-age``.

TCB floor: the decision plane's own SEV-SNP evidence was held to no TCB
floor and no validity window. ``verify_signer_evidence(snp_tcb_floor=...)``
and the releasers' ``--min-dp-snp-tcb``.
"""

from __future__ import annotations

import datetime
import json
import pathlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from occam import release_log as rl
from occam import release_statement as rs
from occam import share_releaser as sr
from occam import signer_evidence as se
from occam.errors import VerificationError

FIX = pathlib.Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte
RS = json.loads((FIX / "release_statement.json").read_text(encoding="utf-8"))
RL = json.loads((FIX / "release_log.json").read_text(encoding="utf-8"))
KEYS = [rs.load_public_key(k["pem"]) for k in RS["pinned"]]
SK = ec.derive_private_key(int("5e" * 32, 16), ec.SECP256R1())
NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
LIVE = pathlib.Path(__file__).resolve().parents[1] / "occam" / "testing" / "vectors"  # the lab report the SDK ships

pytestmark = pytest.mark.filterwarnings("ignore:Parsed a serial number which wasn't positive")

A, B, C, D = "a1" * 48, "b2" * 48, "c3" * 48, "d4" * 48
TIMES = ["2026-10-30T09:00:00Z", "2026-11-06T09:00:00Z", "2026-11-13T09:00:00Z", "2026-11-20T09:00:00Z"]


# ── the format: the shared vectors ────────────────────────────────────────

@pytest.mark.parametrize("v", RS["retires_accepted"], ids=lambda v: v["name"])
def test_s_rellogretire_a_retiring_vector_verifies_and_signs_back(v):
    rel = rs.verify(v["envelope"], KEYS)
    assert rel.retires == tuple(v["release"]["retires"])
    assert rel.decision_plane_measurement == v["release"]["decision_plane_measurement"]
    kid = v["envelope"]["signatures"][0]["keyid"]
    sk = {RS["pinned"][0]["keyid"]: SK}[kid]
    assert rs.sign(rel, sk) == v["envelope"]


@pytest.mark.parametrize("v", RS["retires_refused"], ids=lambda v: "%s: %s" % (v["code"], v["name"]))
def test_s_rellogretire_a_refused_retiring_vector_is_refused_under_its_code(v):
    with pytest.raises(rs.ReleaseStatementError) as e:
        rs.verify(v["envelope"], KEYS)
    assert e.value.code == v["code"], str(e.value)


def test_s_rellogretire_every_retires_refusal_has_a_vector():
    assert "retires" in {v["code"] for v in RS["retires_refused"]}


def test_s_rellogretire_a_statement_retiring_nothing_keeps_its_bytes():
    # Every accepted vector of before signs back to its bytes: no "retires" key.
    for v in RS["accepted"]:
        rel = rs.verify(v["envelope"], KEYS)
        assert rel.retires == ()
        assert "retires" not in json.loads(rs.payload_of(rel))["predicate"]


def test_s_rellogretire_sign_refuses_its_own_measurement_and_disorder():
    with pytest.raises(rs.ReleaseStatementError) as e:
        rs.sign(rs.Release(A, "c" * 40, TIMES[0], (), (A,)), SK)
    assert e.value.code == "retires"
    with pytest.raises(rs.ReleaseStatementError):
        rs.sign(rs.Release(A, "c" * 40, TIMES[0], (), (C, B)), SK)


# ── the rule, in the log ──────────────────────────────────────────────────

def write_log(d: pathlib.Path, releases):
    (d / "entries").mkdir(parents=True)
    (d / "heads").mkdir()
    hashes = []
    for i, rel in enumerate(releases):
        env = rs.sign(rel, SK)
        (d / "entries" / f"{i:06d}.dsse.json").write_text(rs.envelope_text(env), encoding="utf-8")
        hashes.append(rl.leaf_hash(rl.entry_leaf(env)))
        h = rl.sign_head(i + 1, rl.mth(hashes), TIMES[i], SK)
        (d / "heads" / f"{i + 1:06d}.dsse.json").write_text(rs.envelope_text(h), encoding="utf-8")


def rel(dp, i, retires=()):
    return rs.Release(dp, f"{i:040x}", TIMES[i], (), tuple(sorted(retires)))


def test_s_rellogretire_the_shared_retiring_log_accepts_what_it_says(tmp_path):
    d = tmp_path / "log"
    (d / "entries").mkdir(parents=True)
    (d / "heads").mkdir()
    for i, e in enumerate(RL["retiring_log"]["entries"]):
        (d / "entries" / f"{i:06d}.dsse.json").write_text(rs.envelope_text(e), encoding="utf-8")
    for i, h in enumerate(RL["retiring_log"]["heads"]):
        (d / "heads" / f"{i + 1:06d}.dsse.json").write_text(rs.envelope_text(h), encoding="utf-8")
    log = rl.read_log(d, KEYS, now=NOW)
    assert [x.hex() for x in log.leaf_hashes()] == RL["retiring_log"]["leaf_hashes"]
    assert rl.trusted_measurements(log, KEYS, now=NOW) == RL["retiring_log"]["accepted_after"]
    assert not set(RL["retiring_log"]["retired"]) & set(rl.trusted_measurements(log, KEYS, now=NOW))


def test_s_rellogretire_a_later_entry_retires_an_earlier_one(tmp_path):
    write_log(tmp_path, [rel(A, 0), rel(B, 1), rel(C, 2, retires=[A])])
    log = rl.read_log(tmp_path, KEYS, now=NOW)
    excluded = []
    accepted, _ = rl.accepted_statements(log, NOW, excluded=excluded)
    assert {r.decision_plane_measurement for _i, r, _s in accepted} == {B, C}
    assert [(i, r.decision_plane_measurement) for i, r, _w in excluded] == [(0, A)]


def test_s_rellogretire_a_retirement_is_permanent(tmp_path):
    # A statement naming A again after its retirement does not bring it back.
    write_log(tmp_path, [rel(A, 0), rel(B, 1, retires=[A]), rel(A, 2)])
    assert rl.trusted_measurements(tmp_path, KEYS, now=NOW) == [B]


def test_s_rellogretire_a_retirement_before_the_statement_holds_too(tmp_path):
    write_log(tmp_path, [rel(B, 0, retires=[A]), rel(A, 1)])
    assert rl.trusted_measurements(tmp_path, KEYS, now=NOW) == [B]


def test_s_rellogretire_a_retirement_under_no_head_retires_nothing(tmp_path):
    write_log(tmp_path, [rel(A, 0), rel(B, 1, retires=[A])])
    (tmp_path / "heads" / "000002.dsse.json").unlink()
    assert rl.trusted_measurements(tmp_path, KEYS, now=NOW) == [A]


def test_s_rellogretire_the_minimum_age_does_not_hold_a_retirement(tmp_path):
    # The retiring entry is young (held back), and still retires.
    write_log(tmp_path, [rel(A, 0), rel(B, 1, retires=[A])])
    log = rl.read_log(tmp_path, KEYS, now=NOW)
    when = datetime.datetime(2026, 11, 7, tzinfo=datetime.timezone.utc)
    accepted, held = rl.accepted_statements(log, when, 7 * 86400)
    assert accepted == [] and [r.decision_plane_measurement for _i, r, _s, _a in held] == [B]


def test_s_rellogretire_min_index_and_max_age(tmp_path):
    write_log(tmp_path, [rel(A, 0), rel(B, 1), rel(C, 2)])
    assert rl.trusted_measurements(tmp_path, KEYS, now=NOW, min_index=1) == [B, C]
    # On 12-01 with 20 days: A (10-30) and B (11-06) are older; C (11-13) is not.
    assert rl.trusted_measurements(tmp_path, KEYS, now=NOW, max_age_days=20) == [C]
    with pytest.raises(ValueError):
        rl.trusted_measurements(tmp_path, KEYS, now=NOW, max_age_days=0)
    with pytest.raises(ValueError):
        rl.trusted_measurements(tmp_path, KEYS, now=NOW, min_index=-1)


def test_s_rellogretire_the_state_keeps_min_index_and_only_forward(tmp_path):
    write_log(tmp_path / "log", [rel(A, 0), rel(B, 1), rel(C, 2)])
    state = tmp_path / "state.json"
    assert rl.trusted_measurements(tmp_path / "log", KEYS, now=NOW, state=state, min_index=2) == [C]
    assert json.loads(state.read_text())["min_index"] == 2
    # A lower floor given later does not lower it.
    assert rl.trusted_measurements(tmp_path / "log", KEYS, now=NOW, state=state, min_index=0) == [C]


def test_s_rellogretire_a_state_without_min_index_keeps_its_bytes(tmp_path):
    write_log(tmp_path / "log", [rel(A, 0)])
    state = tmp_path / "state.json"
    rl.trusted_measurements(tmp_path / "log", KEYS, now=NOW, state=state)
    assert set(json.loads(state.read_text())) == {"version", "held", "first_seen"}


# ── the share releaser ────────────────────────────────────────────────────

def releaser(tmp_path, releases, **kw):
    write_log(tmp_path / "log", releases)
    lines = []
    r = sr.ReleaseLog(tmp_path / "log", KEYS, log=lines.append, now=lambda: NOW, **kw)
    return r, lines


def test_s_rellogretire_the_releaser_refuses_a_retired_measurement(tmp_path):
    r, lines = releaser(tmp_path, [rel(A, 0), rel(B, 1, retires=[A])])
    assert set(r.refresh()) == {B}
    assert any("entry 0" in x and "retired" in x for x in lines)


def test_s_rellogretire_the_releaser_applies_min_index_from_its_state(tmp_path):
    state = tmp_path / "state.json"
    r, _ = releaser(tmp_path, [rel(A, 0), rel(B, 1)], state=state, min_index=1)
    assert set(r.refresh()) == {B}
    # Restarted with a lower floor: the state's is kept.
    r2 = sr.ReleaseLog(tmp_path / "log", KEYS, log=lambda _x: None, now=lambda: NOW, state=state, min_index=0)
    assert r2.min_index == 1 and set(r2.refresh()) == {B}


def test_s_rellogretire_the_releaser_max_age(tmp_path):
    r, _ = releaser(tmp_path, [rel(A, 0), rel(B, 1), rel(C, 2)], max_age_secs=20 * 86400)
    assert set(r.refresh()) == {C}


def test_s_rellogretire_release_statements_apply_retirement(tmp_path):
    for i, x in enumerate([rel(A, 0), rel(B, 1, retires=[A])]):
        (tmp_path / f"{i}.dsse.json").write_text(rs.envelope_text(rs.sign(x, SK)), encoding="utf-8")
    assert set(sr.ReleaseStatements(tmp_path, KEYS, log=lambda _x: None).measurements()) == {B}


def test_release_statements_are_verified_again_only_when_a_file_moves(tmp_path, monkeypatch):
    """The releaser asks for the measurements before every token, an
    anonymous caller's included: the directory is verified in full when a
    statement file is added, changed or removed, or REREAD_EVERY seconds on,
    never at each call."""
    (tmp_path / "0.dsse.json").write_text(rs.envelope_text(rs.sign(rel(A, 0), SK)), encoding="utf-8")
    reads = []
    real = sr.read_statements
    monkeypatch.setattr(sr, "read_statements", lambda *a, **k: reads.append(1) or real(*a, **k))
    stm = sr.ReleaseStatements(tmp_path, KEYS, log=lambda _x: None)
    for _ in range(50):
        assert set(stm.measurements()) == {A}
    assert len(reads) == 1
    (tmp_path / "1.dsse.json").write_text(rs.envelope_text(rs.sign(rel(B, 1, retires=[A]), SK)), encoding="utf-8")
    assert set(stm.measurements()) == {B} and len(reads) == 2
    (tmp_path / "1.dsse.json").unlink()
    assert set(stm.measurements()) == {A} and len(reads) == 3
    clock = [sr.time.monotonic()]
    monkeypatch.setattr(sr.time, "monotonic", lambda: clock[0])
    stm.measurements()
    reads.clear()
    clock[0] += stm.REREAD_EVERY + 1
    assert set(stm.measurements()) == {A} and len(reads) == 1


@pytest.mark.parametrize("argv, message", [
    (["--release-log-min-index", "2"], sr.MIN_INDEX_NEEDS_LOG),
    (["--release-log", "L", "--release-log-min-index", "2"], sr.MIN_INDEX_NEEDS_STATE),
    (["--max-statement-age", "30"], sr.MAX_AGE_NEEDS_LOG),
])
def test_s_rellogretire_the_releaser_options_are_refused_alone(argv, message):
    import argparse
    ns = argparse.Namespace(release_key=["k"], release_statements=None, release_log=None, min_statement_age=0,
                            release_log_state=None, release_log_min_index=0, max_statement_age=None,
                            decision_plane_measurement=[])
    for k, v in zip(argv[::2], argv[1::2]):
        setattr(ns, k.lstrip("-").replace("-", "_"), int(v) if k == "--release-log-min-index" else
                (float(v) if k == "--max-statement-age" else v))
    with pytest.raises(SystemExit) as e:
        sr.check_release_options(ns)
    assert str(e.value) == message


def test_s_rellogretire_option_values_are_checked():
    import argparse
    for bad in ("0", "3651", "x", "nan"):
        with pytest.raises(argparse.ArgumentTypeError):
            sr.max_statement_age_arg(bad)
    for bad in ("-1", "x"):
        with pytest.raises(argparse.ArgumentTypeError):
            sr.min_index_arg(bad)
    assert sr.max_statement_age_arg("30") == 30 and sr.min_index_arg("4") == 4


# ── the decision plane's evidence ─────────────────────────────────────────

@pytest.fixture(scope="module")
def live():
    return se.verify_snp_report((LIVE / "amd-turin-report.bin").read_bytes(), (LIVE / "amd-turin-vcek.der").read_bytes(),
                                (LIVE / "amd-turin-cert-chain.pem").read_bytes())


def test_s_reldptcb_the_real_turin_report_reads_its_levels(live):
    # Measured on the vector: current, committed and launch 0,0,1,71 FMC 0;
    # reported microcode 0; the VCEK issued for 0,0,1,71 FMC 0.
    assert live.cpuid == (0x1A, 0x02)
    assert live.vcek_tcb == {"bl": 0, "tee": 0, "snp": 1, "ucode": 71, "fmc": 0}
    assert se.snp_tcb_problem(live, "0,0,1,71") is None
    assert se.snp_tcb_problem(live, "0,0,1,71,0") is None


@pytest.mark.parametrize("floor, word", [("0,0,1,72", "committed"), ("0,0,2,0", "committed"),
                                         ("1,0,1,71", "committed"), ("0,0,1,71,1", "committed")])
def test_s_reldptcb_a_floor_above_the_committed_level_is_refused(live, floor, word):
    assert word in (se.snp_tcb_problem(live, floor) or "")


def test_s_reldptcb_the_reported_level_is_not_held_to_the_floor(live):
    # reported carries microcode 0 on this report: a floor of 71 still passes.
    assert live.reported_tcb[7] == 0 and se.snp_tcb_problem(live, "0,0,1,71") is None


def _with(live, **kw):
    import dataclasses
    return dataclasses.replace(live, **kw)


def test_s_reldptcb_the_launch_level_is_held(live):
    low = bytes([0, 0, 0, 1, 0, 0, 0, 70])  # Turin layout: ucode 70
    assert "launch" in se.snp_tcb_problem(_with(live, launch_tcb=low), "0,0,1,71")


def test_s_reldptcb_the_signing_vceks_level_is_held(live):
    assert "VCEK" in se.snp_tcb_problem(_with(live, vcek_tcb={"bl": 0, "tee": 0, "snp": 1, "ucode": 70}),
                                        "0,0,1,71")
    assert "no TCB extensions" in se.snp_tcb_problem(_with(live, vcek_tcb=None), "0,0,1,71")


def test_s_reldptcb_current_below_committed_or_reported_is_refused(live):
    low = bytes([0, 0, 0, 1, 0, 0, 0, 70])
    assert "below the committed" in se.snp_tcb_problem(_with(live, current_tcb=low), "0,0,0,0")
    high = bytes([0, 0, 0, 2, 0, 0, 0, 71])
    assert "below the reported" in se.snp_tcb_problem(_with(live, reported_tcb=high), "0,0,0,0")


def test_s_reldptcb_the_milan_genoa_layout(live):
    # A Genoa report: BL [0], TEE [1], SNP [6], UCODE [7]; no FMC.
    w = bytes([3, 0, 0, 0, 0, 0, 22, 213])
    g = _with(live, product="Genoa", cpuid=(0x19, 0x11), current_tcb=w, reported_tcb=w, committed_tcb=w,
              launch_tcb=w, vcek_tcb={"bl": 3, "tee": 0, "snp": 22, "ucode": 213})
    assert se.snp_tcb_problem(g, "3,0,22,213,9") is None  # FMC of the floor ignored on Genoa
    assert "committed" in se.snp_tcb_problem(g, "3,0,23,213")
    # A CPUID that names another generation than the chain's.
    assert "cannot be told" in se.snp_tcb_problem(_with(g, cpuid=(0x1A, 0x02)), "0,0,0,0")


def test_s_reldptcb_a_composed_report_without_levels_is_refused_under_a_floor(live):
    bare = se.SnpReport(version=5, policy=0x30000, measurement=b"\x77" * 48, report_data=b"\0" * 64,
                        reported_tcb=b"\0" * 8, chip_id=b"\0" * 64, product="Turin")
    assert "not read" in se.snp_tcb_problem(bare, "0,0,0,0")


def test_s_reldptcb_a_malformed_floor_is_a_value_error():
    with pytest.raises(ValueError):
        se.verify_signer_evidence(b"{}", trusted_measurements=["77" * 48], snp_tcb_floor="1,2,3")


def test_s_reldptcb_the_validity_window_is_checked():
    report, vcek, chain = ((LIVE / "amd-turin-report.bin").read_bytes(), (LIVE / "amd-turin-vcek.der").read_bytes(),
                           (LIVE / "amd-turin-cert-chain.pem").read_bytes())
    se.verify_snp_report(report, vcek, chain, now=datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc))
    with pytest.raises(VerificationError, match="VCEK is not valid"):
        se.verify_snp_report(report, vcek, chain, now=datetime.datetime(2026, 9, 1, tzinfo=datetime.timezone.utc))
    with pytest.raises(VerificationError, match="not valid"):
        se.verify_snp_report(report, vcek, chain, now=datetime.datetime(2049, 1, 1, tzinfo=datetime.timezone.utc))


def test_s_reldptcb_the_floor_reaches_verify_signer_evidence(monkeypatch, live):
    key = ec.generate_private_key(ec.SECP256R1())
    import base64

    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    n = key.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}
    jwk["kid"] = se.jwk_thumbprint(jwk)
    parsed = _with(live, measurement=b"\x77" * 48, report_data=se.binding_for_jwk(jwk), policy=0x30000)
    monkeypatch.setattr(se, "verify_snp_report", lambda *a, **k: parsed)
    doc = json.dumps({"binding": se.BINDING, "tee_type": "SEV_SNP", "kid": jwk["kid"], "jwk": jwk,
                      "report": "AA", "vcek": "AA", "cert_chain": "x"}).encode()
    assert se.verify_signer_evidence(doc, trusted_measurements=["77" * 48], snp_tcb_floor="0,0,1,71").kid == jwk["kid"]
    with pytest.raises(VerificationError, match="does not meet your floor"):
        se.verify_signer_evidence(doc, trusted_measurements=["77" * 48], snp_tcb_floor="0,0,1,72")


def test_s_reldptcb_the_releasers_signer_hands_its_floor_on(monkeypatch):
    seen = {}

    def fake(evidence, **kw):
        seen.update(kw)
        raise VerificationError("stop")
    monkeypatch.setattr(sr, "verify_signer_evidence", fake)
    t = sr.TeeSigner.__new__(sr.TeeSigner)
    t.measurements, t.statements, t._refresh_trusted, t.dp_snp_tcb = ["77" * 48], None, None, {"bl": 0, "tee": 0,
                                                                                               "snp": 1, "ucode": 71}
    with pytest.raises(VerificationError):
        t._verify(b"{}")
    assert seen["snp_tcb_floor"] == {"bl": 0, "tee": 0, "snp": 1, "ucode": 71}


def test_s_reldptcb_occam_image_releaser_hands_the_options_on(tmp_path):
    from occam import image
    argv = image._dp_trust_args(3, 30.0, "0,0,1,71")
    assert argv == ["--release-log-min-index", "3", "--max-statement-age", "30", "--min-dp-snp-tcb", "0,0,1,71"]
    assert image._dp_trust_args(0, None, None) == []


# ── a cached signer key is held to the set trusted NOW ────────────────────
# A running releaser verified a decision plane's key once; that plane is then
# retired (a `retires` statement, a statement removed) or ages out
# (--max-statement-age). Its still-running guests present the SAME kid, so no
# unknown kid ever makes the releaser refresh: the key must be refused all
# the same, before the token is verified.

def _signing_key():
    import base64

    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    sk = ec.generate_private_key(ec.SECP256R1())
    n = sk.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}
    jwk["kid"] = se.jwk_thumbprint(jwk)
    return sk, jwk


def _mint(sk, kid, nonce):
    import base64
    import time
    import uuid

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    body = {"aud": "aud-x", "tenant_id": "t-1", "policy_result": "pass", "exp": int(time.time()) + 600,
            "jti": str(uuid.uuid4()), "eat_nonce": nonce, "nonce": nonce}
    h = b64(json.dumps({"alg": "ES256", "kid": kid}).encode())
    c = b64(json.dumps(body).encode())
    r, s = decode_dss_signature(sk.sign(f"{h}.{c}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{h}.{c}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def _cached_tee(monkeypatch, statements, measurement):
    """A TeeSigner that verified, at start, the key of a decision plane of
    `measurement` (the AMD check stood in for, still held to the trusted
    list as verify_signer_evidence holds it)."""
    from occam.signer_evidence import UntrustedMeasurement
    import types

    sk, jwk = _signing_key()

    def verify(_ev, trusted_measurements, **_kw):
        if measurement not in trusted_measurements:
            raise UntrustedMeasurement(bytes.fromhex(measurement))
        return types.SimpleNamespace(kid=jwk["kid"], jwk=jwk,
                                     report=types.SimpleNamespace(measurement=bytes.fromhex(measurement)))
    monkeypatch.setattr(sr, "verify_signer_evidence", verify)

    class Tee(sr.TeeSigner):
        MIN_GAP = 0
        REFRESH_EVERY = 0

        def _fetch(self, url):
            return b"{}"
    tee = Tee("https://cp.example/.well-known/signer-evidence", [], False, statements=statements)
    assert list(tee.keys) == [jwk["kid"]]
    # Past every token check, the last before the nonce is spent: where a
    # token the cached key verifies stops in this test.
    tee.revocation_refusal = lambda _claims: "stopped at the revocation lookup"
    return tee, sk, jwk


def _post(tee, sk, kid, capsys):
    """POST /share through the real handler; -> (status, the refusal's reason)."""
    import argparse
    import io

    nonces = sr.NonceBook()
    args = argparse.Namespace(audience="aud-x", tenant="t-1", measurement=[], policy_signer=None, min_set_epoch=1)
    handler = sr.make_handler({"disk": "c2hhcmU="}, args, tee, nonces)
    body = json.dumps({"name": "disk", "attestation_jwt": _mint(sk, kid, nonces.issue("192.0.2.1"))}).encode()
    h = handler.__new__(handler)
    h.path, h.headers, h.rfile = "/share", {"Content-Length": str(len(body))}, io.BytesIO(body)
    got = []
    h._json = lambda code, _obj: got.append(code)
    capsys.readouterr()
    h.do_POST()
    refused = [x for x in capsys.readouterr().err.splitlines() if x.startswith("refused 'disk'")]
    return got[0], refused[-1] if refused else ""


def test_s_relcachedkid_a_log_retirement_refuses_the_cached_key(tmp_path, monkeypatch, capsys):
    write_log(tmp_path / "log", [rel(A, 0), rel(B, 1, retires=[A])])
    head2 = tmp_path / "log" / "heads" / "000002.dsse.json"
    aside = tmp_path / "head2"
    head2.rename(aside)  # the retirement written, not yet under a head
    r = sr.ReleaseLog(tmp_path / "log", KEYS, log=lambda _x: None, now=lambda: NOW)
    assert set(r.refresh()) == {A}
    tee, sk, jwk = _cached_tee(monkeypatch, r, A)
    assert _post(tee, sk, jwk["kid"], capsys) == (403, "refused 'disk': stopped at the revocation lookup")
    aside.rename(head2)
    assert set(r.refresh()) == {B}  # the poll's read sees the retirement
    code, why = _post(tee, sk, jwk["kid"], capsys)
    assert code == 403 and "stopped at the revocation lookup" not in why, why
    assert jwk["kid"] not in tee.keys


def test_s_relcachedkid_an_aged_out_statement_refuses_the_cached_key(tmp_path, monkeypatch, capsys):
    write_log(tmp_path / "log", [rel(A, 0)])
    clock = [NOW]
    r = sr.ReleaseLog(tmp_path / "log", KEYS, log=lambda _x: None, now=lambda: clock[0], max_age_secs=40 * 86400)
    assert set(r.refresh()) == {A}  # published 10-30, 32 days old on 12-01
    tee, sk, jwk = _cached_tee(monkeypatch, r, A)
    assert _post(tee, sk, jwk["kid"], capsys)[1].endswith("stopped at the revocation lookup")
    clock[0] = NOW + datetime.timedelta(days=14)  # 46 days old, and no read of the log since
    assert set(r.measurements()) == set()
    code, why = _post(tee, sk, jwk["kid"], capsys)
    assert code == 403 and "stopped at the revocation lookup" not in why, why


def test_s_relcachedkid_a_statement_retired_in_the_directory_refuses_the_cached_key(tmp_path, monkeypatch, capsys):
    d = tmp_path / "statements"
    d.mkdir()
    (d / "0.dsse.json").write_text(rs.envelope_text(rs.sign(rel(A, 0), SK)), encoding="utf-8")
    stm = sr.ReleaseStatements(d, KEYS, log=lambda _x: None)
    tee, sk, jwk = _cached_tee(monkeypatch, stm, A)
    assert _post(tee, sk, jwk["kid"], capsys)[1].endswith("stopped at the revocation lookup")
    (d / "1.dsse.json").write_text(rs.envelope_text(rs.sign(rel(B, 1, retires=[A]), SK)), encoding="utf-8")
    code, why = _post(tee, sk, jwk["kid"], capsys)
    assert code == 403 and "stopped at the revocation lookup" not in why, why
    assert jwk["kid"] not in tee.keys
