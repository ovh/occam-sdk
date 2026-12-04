"""occam.release_log held to the vectors written outside it.

``vectors/release_log.json`` is written by
the service's vector generator from RFC 9162's recursive
definitions, and reproduces the roots the Certificate Transparency
implementations publish for their eight-leaf tree. This module's generators
must write the same proofs, its iterative verifiers accept every one and
refuse every altered one, and its heads, bundles and log directory refuse
each vector under its code.
"""

from __future__ import annotations

import copy
import datetime
import json
import pathlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from occam import release_log as rl
from occam import release_statement as rs

VECTOR_DIR = pathlib.Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = VECTOR_DIR / "release_log.json"
V = json.loads(FIXTURE.read_text(encoding="utf-8"))
KEYS = [rs.load_public_key(k["pem"]) for k in V["pinned"]]
SK = ec.derive_private_key(int("5e" * 32, 16), ec.SECP256R1())
OTHER = ec.derive_private_key(int("07" * 32, 16), ec.SECP256R1())
NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)

CT = [bytes.fromhex(x) for x in V["ct"]["leaves"]]
CT_H = [rl.leaf_hash(d) for d in CT]
BIG = [bytes.fromhex(x) for x in V["thirteen"]["leaves"]]
BIG_H = [rl.leaf_hash(d) for d in BIG]


def hexes(xs):
    return [x.hex() for x in xs]


def test_the_leaf_hashes_and_roots_are_the_fixtures():
    assert hexes(CT_H) == V["ct"]["leaf_hashes"]
    for n in range(1, 9):
        assert rl.mth(CT_H[:n]).hex() == V["ct"]["roots"][str(n)]
    assert rl.mth([]).hex() == V["empty_root"]
    assert rl.mth(BIG_H).hex() == V["thirteen"]["root"]


def test_the_ct_published_root_of_eight_leaves():
    # The published value itself, so that this test does not hold the module
    # to the fixture alone.
    assert rl.mth(CT_H).hex() == "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"


INCLUSION = [("ct", c) for c in V["ct"]["inclusion"]] + [("thirteen", c) for c in V["thirteen"]["inclusion"]]
CONSISTENCY = ([("ct", c) for c in V["ct"]["consistency"]]
               + [("thirteen", c) for c in V["thirteen"]["consistency"]])


@pytest.mark.parametrize("tree,case", INCLUSION, ids=lambda c: c if isinstance(c, str) else
                         f"{c['index']}-of-{c['tree_size']}")
def test_inclusion_proofs_are_the_fixtures_and_verify(tree, case):
    h = CT_H if tree == "ct" else BIG_H
    leaves = h[:case["tree_size"]]
    proof = rl.inclusion_proof(leaves, case["index"])
    assert hexes(proof) == case["proof"]
    root = rl.mth(leaves)
    rl.verify_inclusion(leaves[case["index"]], case["index"], case["tree_size"], proof, root)


@pytest.mark.parametrize("tree,case", CONSISTENCY, ids=lambda c: c if isinstance(c, str) else
                         f"{c['from']}-to-{c['to']}")
def test_consistency_proofs_are_the_fixtures_and_verify(tree, case):
    h = CT_H if tree == "ct" else BIG_H
    proof = rl.consistency_proof(h[:case["to"]], case["from"])
    assert hexes(proof) == case["proof"]
    rl.verify_consistency(case["from"], case["to"], rl.mth(h[:case["from"]]), rl.mth(h[:case["to"]]), proof)


def test_every_altered_inclusion_proof_is_refused():
    # Every proof of the 13-leaf tree, every index: one hash flipped, one
    # dropped, one added, another index, another size: each refused.
    root = rl.mth(BIG_H)
    for i in range(13):
        p = rl.inclusion_proof(BIG_H, i)
        rl.verify_inclusion(BIG_H[i], i, 13, p, root)
        for j in range(len(p)):
            bad = list(p)
            bad[j] = bytes([bad[j][0] ^ 1]) + bad[j][1:]
            with pytest.raises(rl.ReleaseLogError, match="^proof"):
                rl.verify_inclusion(BIG_H[i], i, 13, bad, root)
        with pytest.raises(rl.ReleaseLogError):
            rl.verify_inclusion(BIG_H[i], i, 13, p[:-1], root)
        with pytest.raises(rl.ReleaseLogError):
            rl.verify_inclusion(BIG_H[i], i, 13, p + [b"\x00" * 32], root)
        with pytest.raises(rl.ReleaseLogError):
            rl.verify_inclusion(BIG_H[i], (i + 1) % 13, 13, p, root)
        with pytest.raises(rl.ReleaseLogError):
            rl.verify_inclusion(BIG_H[(i + 1) % 13], i, 13, p, root)
    with pytest.raises(rl.ReleaseLogError, match="^index"):
        rl.verify_inclusion(BIG_H[0], 13, 13, [], root)
    # A proof too short for the tree's depth whose running hash still lands
    # on the root (an inner node presented as a leaf): refused on sn alone.
    left = rl.mth(BIG_H[:8])
    with pytest.raises(rl.ReleaseLogError, match="^proof"):
        rl.verify_inclusion(left, 0, 13, [rl.mth(BIG_H[8:])], root)


def test_every_consistency_pair_verifies_and_every_alteration_is_refused():
    for n in range(1, 14):
        for m in range(1, n + 1):
            p = rl.consistency_proof(BIG_H[:n], m)
            old, new = rl.mth(BIG_H[:m]), rl.mth(BIG_H[:n])
            rl.verify_consistency(m, n, old, new, p)
            for j in range(len(p)):
                bad = list(p)
                bad[j] = bytes([bad[j][0] ^ 1]) + bad[j][1:]
                with pytest.raises(rl.ReleaseLogError, match="^consistency"):
                    rl.verify_consistency(m, n, old, new, bad)
            with pytest.raises(rl.ReleaseLogError):
                rl.verify_consistency(m, n, old, b"\x00" * 32, p)
            if m < n:
                with pytest.raises(rl.ReleaseLogError):
                    rl.verify_consistency(m, n, b"\x00" * 32, new, p)
                with pytest.raises(rl.ReleaseLogError):
                    rl.verify_consistency(m, n, old, new, p[:-1])
    with pytest.raises(rl.ReleaseLogError):
        rl.verify_consistency(3, 2, rl.mth(BIG_H[:3]), rl.mth(BIG_H[:2]), [])


def test_the_heads_verify_and_sign_back_to_the_fixtures_bytes():
    for env, want in zip(V["log"]["heads"], V["log"]["head_values"]):
        h = rl.verify_head(env, KEYS)
        assert (h.tree_size, h.root_hash, h.issued_at) == (want["tree_size"], want["root_hash"], want["issued_at"])
        assert rl.sign_head(h.tree_size, h.root, h.issued_at, SK) == env


@pytest.mark.parametrize("case", V["heads_refused"], ids=lambda c: c["name"])
def test_each_refused_head_is_refused_under_its_code(case):
    with pytest.raises(rl.ReleaseLogError) as e:
        rl.verify_head(case["head"], KEYS)
    assert e.value.code == case["code"]


def test_a_head_is_never_a_statement():
    with pytest.raises(rs.ReleaseStatementError) as e:
        rs.verify(V["log"]["heads"][0], KEYS)
    assert e.value.code == "payload_type"


@pytest.mark.parametrize("case", V["inclusion_accepted"], ids=lambda c: f"{c['statement']}-{c['bundle']['index']}")
def test_each_inclusion_bundle_is_accepted(case):
    stmt = V["log"]["entries"][case["statement"]]
    release, head = rl.verify_inclusion_bundle(stmt, case["bundle"], KEYS)
    assert release == rs.verify(stmt, KEYS)
    assert head == rl.verify_head(case["bundle"]["head"], KEYS)
    assert case["bundle"]["index"] < head.tree_size


@pytest.mark.parametrize("case", V["inclusion_refused"], ids=lambda c: c["name"])
def test_each_refused_bundle_is_refused_under_its_code(case):
    with pytest.raises(rl.ReleaseLogError) as e:
        rl.verify_inclusion_bundle(V["log"]["entries"][case["statement"]], case["bundle"], KEYS)
    assert e.value.code == case["code"]


def test_a_bundle_under_another_key_is_refused():
    case = V["inclusion_accepted"][-1]
    with pytest.raises(rl.ReleaseLogError) as e:
        rl.verify_inclusion_bundle(V["log"]["entries"][case["statement"]], case["bundle"],
                                   [OTHER.public_key()])
    assert e.value.code == "keyid"


def test_a_statement_refused_inside_a_good_bundle_is_the_statements_refusal():
    case = V["inclusion_accepted"][-1]
    stmt = copy.deepcopy(V["log"]["entries"][case["statement"]])
    stmt["signatures"][0]["sig"] = rs._b64(bytes(64))
    with pytest.raises(rs.ReleaseStatementError) as e:
        rl.verify_inclusion_bundle(stmt, case["bundle"], KEYS)
    assert e.value.code == "signature"


@pytest.mark.parametrize("doc", V["consistency_accepted"], ids=lambda d: "consistency")
def test_each_consistency_file_is_accepted(doc):
    old, new = rl.verify_consistency_file(doc, KEYS)
    assert old.tree_size <= new.tree_size


@pytest.mark.parametrize("case", V["consistency_refused"], ids=lambda c: c["name"])
def test_each_refused_consistency_file_is_refused_under_its_code(case):
    with pytest.raises(rl.ReleaseLogError) as e:
        rl.verify_consistency_file(case["file"], KEYS)
    assert e.value.code == case["code"]


# ── A log directory ──────────────────────────────────────────────────────

def write_log(d: pathlib.Path, n_heads=3):
    (d / "entries").mkdir(parents=True)
    (d / "heads").mkdir()
    for i, e in enumerate(V["log"]["entries"]):
        (d / "entries" / f"{i:06d}.dsse.json").write_text(rs.envelope_text(e), encoding="utf-8")
    for h in V["log"]["heads"][:n_heads]:
        size = rl.verify_head(h, KEYS).tree_size
        (d / "heads" / f"{size:06d}.dsse.json").write_text(rs.envelope_text(h), encoding="utf-8")


def test_a_log_directory_reads_whole(tmp_path):
    write_log(tmp_path)
    log = rl.read_log(tmp_path, KEYS, now=NOW)
    assert [h.tree_size for h in log.heads] == [1, 2, 3]
    assert [p[2].issued_at for p in log.published()] == [h["issued_at"] for h in V["log"]["head_values"]]
    assert hexes(log.leaf_hashes()) == V["log"]["leaf_hashes"]


def test_an_entry_under_no_head_is_not_published(tmp_path):
    write_log(tmp_path, n_heads=2)
    log = rl.read_log(tmp_path, KEYS, now=NOW)
    assert len(log.published()) == 2
    with pytest.raises(rl.ReleaseLogError, match="not yet published"):
        log.published_at(2)


@pytest.mark.parametrize("how", ["rewritten", "gap", "duplicate", "future", "backdated", "misnamed",
                                 "no head", "a head beyond"])
def test_a_log_that_is_not_append_only_is_refused_whole(tmp_path, how):
    write_log(tmp_path)
    e, h = tmp_path / "entries", tmp_path / "heads"
    now = NOW
    if how == "rewritten":
        # Entry 0 replaced by entry 2: every head's root moves.
        (e / "000000.dsse.json").write_text((e / "000002.dsse.json").read_text(), encoding="utf-8")
        (e / "000002.dsse.json").unlink()
        for f in h.iterdir():
            if f.name == "000003.dsse.json":
                f.unlink()
    elif how == "gap":
        # The last entry renumbered and the head that covers it dropped: the
        # two heads left still match the first two entries, so only the
        # numbering refuses it.
        (e / "000002.dsse.json").rename(e / "000007.dsse.json")
        (h / "000003.dsse.json").unlink()
    elif how == "duplicate":
        (e / "000003.dsse.json").write_text((e / "000000.dsse.json").read_text(), encoding="utf-8")
    elif how == "future":
        now = datetime.datetime(2026, 11, 1, tzinfo=datetime.timezone.utc)
    elif how == "backdated":
        # The head of size 3 issued before the head of size 2.
        root = rl.mth([rl.leaf_hash(rl.entry_leaf(x)) for x in V["log"]["entries"]])
        env = rl.sign_head(3, root, "2026-10-01T00:00:00Z", SK)
        (h / "000003.dsse.json").write_text(rs.envelope_text(env), encoding="utf-8")
    elif how == "misnamed":
        # The newest head under another number: its root and its time still
        # right, only its name refuses it.
        (h / "000003.dsse.json").rename(h / "000009.dsse.json")
    elif how == "no head":
        for f in list(h.iterdir()):
            f.unlink()
    elif how == "a head beyond":
        (e / "000002.dsse.json").unlink()
    elif how == "named as an entry, not JSON":
        (e / "000003.dsse.json").write_text("not a statement", encoding="utf-8")
    elif how == "named as a head, not a head":
        (h / "000004.dsse.json").write_text("{}", encoding="utf-8")
    elif how == "a number of seven digits out of turn":
        (e / "0000003.dsse.json").write_text((e / "000000.dsse.json").read_text(), encoding="utf-8")
    with pytest.raises(rl.ReleaseLogError) as err:
        rl.read_log(tmp_path, KEYS, now=now)
    assert err.value.code == "log"


@pytest.mark.parametrize("how", ["named as an entry, not JSON", "named as a head, not a head",
                                 "a number of seven digits out of turn"])
def test_a_file_named_as_a_log_file_is_held_to_every_rule(tmp_path, how):
    # An audit found: only a name that is not a log file's is
    # ignored; a file so named is read, and refuses the log when wrong.
    test_a_log_that_is_not_append_only_is_refused_whole(tmp_path, how)


def test_a_file_not_named_as_a_log_file_is_ignored_and_said(tmp_path, caplog):
    # An audit found: a stray file (an editor's backup, a
    # .DS_Store, a README) refused the whole log.
    write_log(tmp_path)
    e, h = tmp_path / "entries", tmp_path / "heads"
    strays = [e / ".DS_Store", e / "000001.dsse.json~", e / "README", e / "1.dsse.json",
              h / "000003.dsse.json.tmp", h / "notes.txt"]
    for f in strays:
        f.write_text("not part of the log", encoding="utf-8")
    (e / "subdir.dsse").mkdir()
    with caplog.at_level("WARNING", logger="occam.release_log"):
        log = rl.read_log(tmp_path, KEYS, now=NOW)
    assert log.newest.tree_size == 3
    said = " ".join(r.getMessage() for r in caplog.records)
    for f in strays:
        assert f"{f.parent.name}/{f.name}" in said, said
    assert "ignored, not read" in said


# ── The share releaser's --release-log and --min-statement-age ───────────

from occam import share_releaser as sr  # noqa: E402

DPS = ["a1" * 48, "b2" * 48, "c3" * 48]
TIMES = ["2026-10-30T09:00:00Z", "2026-11-06T09:00:00Z", "2026-11-13T09:00:00Z"]


def synthetic_log(d: pathlib.Path, n_heads=3):
    """Three statements naming three decision planes, a head per append."""
    (d / "entries").mkdir(parents=True)
    (d / "heads").mkdir()
    hashes = []
    for i, dp in enumerate(DPS):
        env = rs.sign(rs.Release(dp, f"{i:040x}", TIMES[i]), SK)
        (d / "entries" / f"{i:06d}.dsse.json").write_text(rs.envelope_text(env), encoding="utf-8")
        hashes.append(rl.leaf_hash(rl.entry_leaf(env)))
        if i < n_heads:
            h = rl.sign_head(i + 1, rl.mth(hashes), TIMES[i], SK)
            (d / "heads" / f"{i + 1:06d}.dsse.json").write_text(rs.envelope_text(h), encoding="utf-8")


def releaser_log(tmp_path, now, min_days=0, n_heads=3):
    synthetic_log(tmp_path, n_heads=n_heads)
    lines = []
    clock = {"now": now}
    r = sr.ReleaseLog(tmp_path, KEYS, int(min_days * 86400), log=lines.append, now=lambda: clock["now"])
    return r, lines, clock


def test_the_releaser_takes_every_published_measurement(tmp_path):
    r, _, _ = releaser_log(tmp_path, NOW)
    named = r.refresh()
    assert set(named) == set(DPS) and "in the log since 2026-10-30T09:00:00Z" in named[DPS[0]]


def test_an_entry_under_no_head_is_not_taken(tmp_path):
    r, _, _ = releaser_log(tmp_path, NOW, n_heads=2)
    assert set(r.refresh()) == set(DPS[:2])


def test_the_minimum_age_holds_a_young_statement_back(tmp_path):
    # On 11-15 with 7 days: the third (in the log since 11-13) is held back.
    r, lines, clock = releaser_log(tmp_path, datetime.datetime(2026, 11, 15, 9, 0, tzinfo=datetime.timezone.utc),
                                   min_days=7)
    assert set(r.refresh()) == set(DPS[:2])
    assert any("not yet accepted" in x and "entry 2" in x for x in lines)
    assert r.last_refused and r.last_refused[0][0] == "entry 2"
    # Exactly seven days after: taken.
    clock["now"] = datetime.datetime(2026, 11, 20, 9, 0, tzinfo=datetime.timezone.utc)
    assert set(r.refresh()) == set(DPS)
    # One second before: not.
    clock["now"] = datetime.datetime(2026, 11, 20, 8, 59, 59, tzinfo=datetime.timezone.utc)
    assert set(r.refresh()) == set(DPS[:2])


def test_a_log_cut_back_under_a_running_releaser_refuses_everything(tmp_path):
    r, lines, _ = releaser_log(tmp_path, NOW)
    assert set(r.refresh()) == set(DPS)
    # Cut back to size 2: the log verifies on its own, but goes back on the
    # head of size 3 this releaser accepted.
    (tmp_path / "heads" / "000003.dsse.json").unlink()
    (tmp_path / "entries" / "000002.dsse.json").unlink()
    assert rl.read_log(tmp_path, KEYS, now=NOW).newest.tree_size == 2
    assert r.refresh() == {}
    assert any("no longer extends" in x for x in lines)


def test_a_fork_of_the_held_size_under_a_running_releaser_refuses_everything(tmp_path):
    r, lines, _ = releaser_log(tmp_path, NOW)
    assert set(r.refresh()) == set(DPS)
    # Another third entry and its head: a log of size 3 that verifies on its
    # own, with another root than the one held.
    env = rs.sign(rs.Release("d4" * 48, "f" * 40, TIMES[2]), SK)
    (tmp_path / "entries" / "000002.dsse.json").write_text(rs.envelope_text(env), encoding="utf-8")
    hashes = [rl.leaf_hash(rl.entry_leaf(json.loads((tmp_path / "entries" / f"{i:06d}.dsse.json").read_text())))
              for i in range(3)]
    (tmp_path / "heads" / "000003.dsse.json").write_text(
        rs.envelope_text(rl.sign_head(3, rl.mth(hashes), TIMES[2], SK)), encoding="utf-8")
    assert rl.read_log(tmp_path, KEYS, now=NOW).newest.tree_size == 3
    assert r.refresh() == {}
    assert any("no longer extends" in x for x in lines)


def test_a_log_that_extends_the_held_head_is_taken(tmp_path):
    r, _, _ = releaser_log(tmp_path, NOW, n_heads=2)
    assert set(r.refresh()) == set(DPS[:2])
    hashes = [rl.leaf_hash(rl.entry_leaf(json.loads((tmp_path / "entries" / f"{i:06d}.dsse.json").read_text())))
              for i in range(3)]
    (tmp_path / "heads" / "000003.dsse.json").write_text(
        rs.envelope_text(rl.sign_head(3, rl.mth(hashes), TIMES[2], SK)), encoding="utf-8")
    assert set(r.refresh()) == set(DPS)


def test_an_unreadable_log_names_nothing(tmp_path):
    r = sr.ReleaseLog(tmp_path / "absent", KEYS, 0, log=lambda s: None, now=lambda: NOW)
    assert r.refresh() == {} and r.last_refused


@pytest.mark.parametrize("argv,msg", [
    (["--release-key", "K", "--release-statements", "D", "--release-log", "L"], "two sources"),
    (["--release-key", "K", "--release-statements", "D", "--min-statement-age", "7"], "needs --release-log"),
    (["--release-log", "L"], "go together"),
    (["--min-statement-age", "400", "--release-key", "K", "--release-log", "L"], None),
])
def test_the_releasers_option_rules(argv, msg):
    base = ["--signer-evidence", "http://127.0.0.1:9/x", "--audience", "a", "--share", "x=/nonexistent"]
    with pytest.raises(SystemExit) as e:
        sr.main(base + argv)
    if msg is None:
        assert e.value.code == 2  # argparse: out of 0..365
    else:
        assert msg in str(e.value.code)


# ── Findings of a verification of the log reader ─────────────────────────

from cryptography.hazmat.primitives import serialization  # noqa: E402

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _day(d, h=9, m=0, s=0):
    return datetime.datetime(2026, 11, d, h, m, s, tzinfo=datetime.timezone.utc)


def _head_over(d: pathlib.Path, size, issued_at):
    hashes = [rl.leaf_hash(rl.entry_leaf(json.loads((d / "entries" / f"{i:06d}.dsse.json").read_text())))
              for i in range(size)]
    (d / "heads" / f"{size:06d}.dsse.json").write_text(
        rs.envelope_text(rl.sign_head(size, rl.mth(hashes), issued_at, SK)), encoding="utf-8")


def _fork_entry_2(d: pathlib.Path):
    env = rs.sign(rs.Release("d4" * 48, "f" * 40, TIMES[2]), SK)
    (d / "entries" / "000002.dsse.json").write_text(rs.envelope_text(env), encoding="utf-8")
    _head_over(d, 3, TIMES[2])


def test_a_head_backdated_by_the_key_holder_does_not_shorten_the_wait(tmp_path):
    # The holder of the release key appends a third statement under a head
    # issued at the previous head's time, 9 days before the releaser sees it:
    # a 7-day minimum still waits 7 days from the releaser's first sight.
    log_dir, state = tmp_path / "log", tmp_path / "state.json"
    synthetic_log(log_dir, n_heads=2)
    clock = {"now": _day(15)}
    r = sr.ReleaseLog(log_dir, KEYS, 7 * 86400, log=lambda s: None, now=lambda: clock["now"], state=state)
    assert set(r.refresh()) == set(DPS[:2])
    _head_over(log_dir, 3, TIMES[1])  # backdated to 11-06
    assert rl.read_log(log_dir, KEYS, now=_day(15)).newest.tree_size == 3
    assert set(r.refresh()) == set(DPS[:2])
    assert r.last_refused and r.last_refused[-1][0] == "entry 2" and f"first seen here {_day(15):%Y-%m-%d}" in \
        r.last_refused[-1][1]
    # A restart reads the first sight back from the state file.
    clock["now"] = _day(21)
    r2 = sr.ReleaseLog(log_dir, KEYS, 7 * 86400, log=lambda s: None, now=lambda: clock["now"], state=state)
    assert set(r2.refresh()) == set(DPS[:2])
    clock["now"] = _day(22, 8, 59, 59)
    assert set(r2.refresh()) == set(DPS[:2])
    clock["now"] = _day(22)
    assert set(r2.refresh()) == set(DPS)


def test_a_new_state_takes_the_log_as_it_is_and_writes_what_it_saw(tmp_path):
    log_dir, state = tmp_path / "log", tmp_path / "state.json"
    synthetic_log(log_dir)
    r = sr.ReleaseLog(log_dir, KEYS, 7 * 86400, log=lambda s: None, now=lambda: _day(21), state=state)
    # Trust on first use: the three count from their heads (10-30, 11-06, 11-13).
    assert set(r.refresh()) == set(DPS)
    doc = json.loads(state.read_text(encoding="utf-8"))
    assert doc["version"] == sr.STATE_VERSION
    assert doc["held"] == {"tree_size": 3, "root_hash": rl.read_log(log_dir, KEYS, now=NOW).newest.root_hash}
    assert sorted(doc["first_seen"].values()) == TIMES
    if hasattr(__import__("os"), "geteuid"):
        assert state.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("text", ["{", "[]", '{"version": "x", "held": {}, "first_seen": {}}',
                                  '{"version": "occam/release-log-state/v1", "held": {"tree_size": 0, '
                                  '"root_hash": "' + "0" * 64 + '"}, "first_seen": {}}',
                                  '{"version": "occam/release-log-state/v1", "held": {"tree_size": 1, '
                                  '"root_hash": "' + "0" * 64 + '"}, "first_seen": {"' + "0" * 64 + '": "now"}}'])
def test_a_state_file_it_did_not_write_is_refused(tmp_path, text):
    state = tmp_path / "state.json"
    state.write_text(text, encoding="utf-8")
    with pytest.raises(sr.ReleaseLogStateError, match="not a state this releaser wrote"):
        sr.ReleaseLog(tmp_path, KEYS, 0, state=state)


def test_the_held_head_survives_a_restart(tmp_path):
    log_dir, state = tmp_path / "log", tmp_path / "state.json"
    synthetic_log(log_dir)
    assert set(sr.ReleaseLog(log_dir, KEYS, 0, log=lambda s: None, now=lambda: NOW, state=state)
               .refresh()) == set(DPS)
    (log_dir / "heads" / "000003.dsse.json").unlink()
    (log_dir / "entries" / "000002.dsse.json").unlink()
    lines = []
    r = sr.ReleaseLog(log_dir, KEYS, 0, log=lines.append, now=lambda: NOW, state=state)
    assert r.refresh() == {} and any("no longer extends" in x for x in lines)


def test_the_held_head_moves_forward_and_a_later_fork_is_refused(tmp_path):
    # Held at size 2, then extended to 3 and taken; a fork AT SIZE 3 must then
    # be refused, which a releaser holding only its first head would miss.
    r, lines, _ = releaser_log(tmp_path, NOW, n_heads=2)
    assert set(r.refresh()) == set(DPS[:2]) and r.held[0] == 2
    _head_over(tmp_path, 3, TIMES[2])
    assert set(r.refresh()) == set(DPS) and r.held[0] == 3
    _fork_entry_2(tmp_path)
    assert rl.read_log(tmp_path, KEYS, now=NOW).newest.tree_size == 3
    assert r.refresh() == {}
    assert any("no longer extends the head of size 3" in x for x in lines)


def test_the_poll_reads_the_log_on_its_own():
    import threading
    calls = threading.Event()
    count = {"n": 0}
    r = sr.ReleaseLog("unused", KEYS, 0, log=lambda s: None)

    def counting():
        count["n"] += 1
        if count["n"] >= 2:
            calls.set()
        return {}
    r.refresh = counting
    t = r.start_polling(every=0.01)
    assert t.daemon and calls.wait(5)


def _pub_pem(tmp_path):
    f = tmp_path / "release-key.pub.pem"
    f.write_bytes(SK.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo))
    return f


def test_main_hands_the_minimum_age_and_the_state_to_the_log_and_starts_its_poll(tmp_path, monkeypatch):
    # Finding 1 of the lot's verification: nothing held main's wiring of
    # --min-statement-age into ReleaseLog.
    made, polled = [], []

    class Stop(Exception):
        pass

    class Fake:
        def __init__(self, path, keys, min_age_secs=0, log=None, now=None, state=None, min_index=0, max_age_secs=None):
            made.append((path, len(list(keys)), min_age_secs, state))
            self.last_refused = []

        def refresh(self):
            return {DPS[0]: "entry 0"}

        def start_polling(self, every=sr.LOG_POLL_SECS):
            polled.append(every)

    def stop(_addr):
        raise Stop
    monkeypatch.setattr(sr, "ReleaseLog", Fake)
    monkeypatch.setattr(sr, "open_listener", stop)
    share = tmp_path / "share"
    share.write_text("AAAA", encoding="utf-8")
    state = tmp_path / "state.json"
    with pytest.raises(Stop):
        sr.main(["--signer-evidence", "http://127.0.0.1:9/x", "--audience", "a", "--share", f"x={share}",
                 "--release-key", str(_pub_pem(tmp_path)), "--release-log", str(tmp_path),
                 "--min-statement-age", "7", "--release-log-state", str(state)])
    assert made == [(str(tmp_path), 1, 7 * 86400, str(state))]
    assert polled == [sr.LOG_POLL_SECS]


@pytest.mark.parametrize("argv,msg", [
    (["--release-key", "K", "--release-log", "L", "--min-statement-age", "7"], "needs --release-log-state"),
    (["--release-key", "K", "--release-statements", "D", "--release-log-state", "S"],
     "--release-log-state needs --release-log"),
])
def test_the_releasers_state_option_rules(argv, msg):
    base = ["--signer-evidence", "http://127.0.0.1:9/x", "--audience", "a", "--share", "x=/nonexistent"]
    with pytest.raises(SystemExit) as e:
        sr.main(base + argv)
    assert msg in str(e.value.code)


def test_a_proof_longer_than_max_proof_is_refused_as_a_bundle():
    case = V["inclusion_accepted"][-1]
    stmt = V["log"]["entries"][case["statement"]]
    for n, code in ((rl.MAX_PROOF + 1, "bundle"), (rl.MAX_PROOF, "proof")):
        b = copy.deepcopy(case["bundle"])
        b["proof"] = ["ab" * 32] * n
        with pytest.raises(rl.ReleaseLogError) as e:
            rl.verify_inclusion_bundle(stmt, b, KEYS)
        assert e.value.code == code, n
    doc = copy.deepcopy(V["consistency_accepted"][0])
    doc["proof"] = ["ab" * 32] * (rl.MAX_PROOF + 1)
    with pytest.raises(rl.ReleaseLogError) as e:
        rl.verify_consistency_file(doc, KEYS)
    assert e.value.code == "bundle"


def test_one_statement_signed_again_is_still_a_duplicate(tmp_path):
    # Entry 0 again with its high-s twin signature: another envelope, the
    # same statement. The duplicate rule is on the statement.
    write_log(tmp_path)
    env = copy.deepcopy(V["log"]["entries"][0])
    sig = rs._unb64(env["signatures"][0]["sig"], "sig")
    s = int.from_bytes(sig[32:], "big")
    env["signatures"][0]["sig"] = rs._b64(sig[:32] + (P256_N - s).to_bytes(32, "big"))
    assert rs.verify(env, KEYS) == rs.verify(V["log"]["entries"][0], KEYS)
    assert rl.entry_leaf(env) != rl.entry_leaf(V["log"]["entries"][0])
    (tmp_path / "entries" / "000003.dsse.json").write_text(rs.envelope_text(env), encoding="utf-8")
    with pytest.raises(rl.ReleaseLogError, match="already in the log"):
        rl.read_log(tmp_path, KEYS, now=NOW)


def test_names_are_ordered_by_their_number_past_six_digits():
    names = ["1000000.dsse.json", "999999.dsse.json", "000001.dsse.json", "1000001.dsse.json"]
    assert rl._numbered(names) == ["000001.dsse.json", "999999.dsse.json", "1000000.dsse.json",
                                   "1000001.dsse.json"]


# ── The published copy, fetched over https ───────────────────────────────

BASE = "https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/release-log"


def served_by(d: pathlib.Path, private=(), status=403):
    """An anonymous reader of a bucket holding ``d``'s files: a missing key
    and a key published without its public ACL both answer ``status``
    (403 for a bucket that is not listable), as FetchAbsent."""
    seen = []

    def get(url):
        seen.append(url)
        assert url.startswith(BASE + "/"), url
        rel = url[len(BASE) + 1:]
        p = d / rel
        if not p.is_file() or rel in private:
            raise rl.FetchAbsent(f"{url}: HTTP {status}")
        return p.read_bytes()
    get.seen = seen
    return get


def test_a_published_copy_is_fetched_and_verified(tmp_path):
    src = tmp_path / "src"
    write_log(src)
    get = served_by(src)
    log = rl.fetch_log(BASE, tmp_path / "out", KEYS, get=get, now=NOW)
    assert [h.tree_size for h in log.heads] == [1, 2, 3]
    assert len(log.entries) == len(V["log"]["entries"])
    for sub in ("entries", "heads"):
        for f in (src / sub).iterdir():
            assert (tmp_path / "out" / sub / f.name).read_bytes() == f.read_bytes()
    # Probed: every entry and one past the last, then a head of each size.
    n = len(V["log"]["entries"])
    assert get.seen[:n + 1] == [f"{BASE}/entries/{i:06d}.dsse.json" for i in range(n + 1)]
    assert get.seen[n + 1:] == [f"{BASE}/heads/{s:06d}.dsse.json" for s in range(1, n + 2)]


def test_heads_of_skipped_sizes_are_absent_not_refused(tmp_path):
    src = tmp_path / "src"
    synthetic_log(src)
    (src / "heads" / "000002.dsse.json").unlink()      # an append of two entries: sizes 1 then 3
    log = rl.fetch_log(BASE, tmp_path / "out", KEYS, get=served_by(src), now=NOW)
    assert [h.tree_size for h in log.heads] == [1, 3]


@pytest.mark.parametrize("status", [403, 404])
def test_an_entry_published_private_refuses_the_copy_whole(tmp_path, status):
    src = tmp_path / "src"
    write_log(src)
    with pytest.raises(rl.ReleaseLogError) as err:
        rl.fetch_log(BASE, tmp_path / "out", KEYS, get=served_by(src, private={"entries/000001.dsse.json"},
                                                                    status=status), now=NOW)
    assert err.value.code == "log"
    assert not (tmp_path / "out").exists()
    assert [p.name for p in tmp_path.iterdir()] == ["src"]       # no partial directory left


def test_a_head_published_private_reads_as_an_older_head(tmp_path):
    src = tmp_path / "src"
    write_log(src)
    log = rl.fetch_log(BASE, tmp_path / "out", KEYS, get=served_by(src, private={"heads/000003.dsse.json"}),
                       now=NOW)
    assert log.newest.tree_size == 2


def test_a_copy_under_another_key_or_altered_is_refused(tmp_path):
    src = tmp_path / "src"
    synthetic_log(src)
    with pytest.raises(rl.ReleaseLogError):
        rl.fetch_log(BASE, tmp_path / "a", [OTHER.public_key()], get=served_by(src), now=NOW)
    h = src / "heads" / "000003.dsse.json"
    h.write_text(rs.envelope_text(rl.sign_head(3, b"\x00" * 32, TIMES[2], SK)), encoding="utf-8")
    with pytest.raises(rl.ReleaseLogError, match="rewritten"):
        rl.fetch_log(BASE, tmp_path / "b", KEYS, get=served_by(src), now=NOW)


def test_fetch_refuses_http_an_existing_out_and_a_large_object(tmp_path):
    src = tmp_path / "src"
    write_log(src)
    with pytest.raises(rl.ReleaseLogError, match="https only"):
        rl.fetch_log("http://x/release-log", tmp_path / "o1", KEYS, get=served_by(src), now=NOW)
    (tmp_path / "o2").mkdir()
    with pytest.raises(rl.ReleaseLogError, match="exists"):
        rl.fetch_log(BASE, tmp_path / "o2", KEYS, get=served_by(src), now=NOW)
    with pytest.raises(rl.ReleaseLogError, match="larger than"):
        rl.fetch_log(BASE, tmp_path / "o3", KEYS, get=lambda url: b"x" * (rs.MAX_STATEMENT_BYTES + 1), now=NOW)


def test_the_releaser_reads_the_published_copy_by_its_url(tmp_path):
    src = tmp_path / "src"
    synthetic_log(src, n_heads=2)
    r = sr.ReleaseLog(BASE, KEYS, 0, log=lambda s: None, now=lambda: NOW, get=served_by(src))
    assert set(r.refresh()) == set(DPS[:2])
    # The next head published: read again, taken.
    hashes = [rl.leaf_hash(rl.entry_leaf(json.loads(p.read_text())))
              for p in sorted((src / "entries").iterdir())]
    head = rl.sign_head(3, rl.mth(hashes), TIMES[2], SK)
    (src / "heads" / "000003.dsse.json").write_text(rs.envelope_text(head), encoding="utf-8")
    assert set(r.refresh()) == set(DPS)
    # Cut back in the bucket: refused, the held head kept.
    (src / "heads" / "000003.dsse.json").unlink()
    (src / "entries" / "000002.dsse.json").unlink()
    assert r.refresh() == {}


def test_the_command_fetches_and_verifies(tmp_path, monkeypatch, capsys):
    from cryptography.hazmat.primitives import serialization
    src = tmp_path / "src"
    (src / "entries").mkdir(parents=True)
    (src / "heads").mkdir()
    hashes = []
    for i, dp in enumerate(DPS):             # issued in the past: main reads the log at the real now
        t = f"2026-10-0{i + 1}T09:00:00Z"
        env = rs.sign(rs.Release(dp, f"{i:040x}", t), SK)
        (src / "entries" / f"{i:06d}.dsse.json").write_text(rs.envelope_text(env), encoding="utf-8")
        hashes.append(rl.leaf_hash(rl.entry_leaf(env)))
        (src / "heads" / f"{i + 1:06d}.dsse.json").write_text(
            rs.envelope_text(rl.sign_head(i + 1, rl.mth(hashes), t, SK)), encoding="utf-8")
    pem = tmp_path / "release-key.pub.pem"
    pem.write_bytes(SK.public_key().public_bytes(serialization.Encoding.PEM,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setattr(rl.fetch_log, "__defaults__", (served_by(src), None))
    assert rl.main(["fetch", "--url", BASE, "--out", str(tmp_path / "out"), "--release-key", str(pem)]) == 0
    out = capsys.readouterr().out
    assert "3 entries, 3 signed heads" in out and DPS[2] in out
    assert rl.main(["verify", "--log", str(tmp_path / "out"), "--release-key", str(pem)]) == 0
    (src / "heads" / "000003.dsse.json").write_text("{}", encoding="utf-8")
    assert rl.main(["fetch", "--url", BASE, "--out", str(tmp_path / "out2"), "--release-key", str(pem)]) == 1


def test_image_hands_a_url_on_unchanged():
    from occam import image
    assert image._release_log_arg(BASE) == BASE
    assert pathlib.Path(image._release_log_arg("rel")).is_absolute()


# ── trusted_measurements: what a Relying Party pins ──────────────────────

def test_the_fixture_log_by_age(tmp_path):
    write_log(tmp_path)
    st = tmp_path / "reader-state.json"   # a minimum age needs the reader's own memory
    dps = [rs.verify(e, KEYS).decision_plane_measurement for e in V["log"]["entries"]]
    assert rl.trusted_measurements(tmp_path, KEYS, now=NOW) == sorted(set(dps))
    # Heads issued 10-30, 11-06, 11-13: on 11-15 with 7 days, the third is too young.
    on = datetime.datetime(2026, 11, 15, 9, 0, tzinfo=datetime.timezone.utc)
    assert rl.trusted_measurements(tmp_path, KEYS, min_age_days=7, state=st, now=on) == sorted(set(dps[:2]))
    exact = datetime.datetime(2026, 11, 20, 9, 0, tzinfo=datetime.timezone.utc)
    assert rl.trusted_measurements(tmp_path, KEYS, min_age_days=7, state=st, now=exact) == sorted(set(dps))
    assert rl.trusted_measurements(tmp_path, KEYS, min_age_days=7, state=st,
                                   now=exact - datetime.timedelta(seconds=1)) == sorted(set(dps[:2]))


def test_a_statement_not_in_the_log_or_under_no_head_is_not_trusted(tmp_path):
    synthetic_log(tmp_path, n_heads=2)
    assert rl.trusted_measurements(tmp_path, KEYS, now=NOW) == sorted(DPS[:2])
    stray = rs.sign(rs.Release("dd" * 48, "f" * 40, TIMES[0]), SK)     # signed, never appended
    assert rs.verify(stray, KEYS).decision_plane_measurement not in rl.trusted_measurements(tmp_path, KEYS, now=NOW)


def test_a_head_that_does_not_verify_refuses_the_whole_answer(tmp_path):
    synthetic_log(tmp_path)
    with pytest.raises(rl.ReleaseLogError):
        rl.trusted_measurements(tmp_path, [OTHER.public_key()], now=NOW)
    h = tmp_path / "heads" / "000003.dsse.json"
    env = json.loads(h.read_text(encoding="utf-8"))
    env["signatures"][0]["sig"] = rs._b64(b"\x01" * 64)
    h.write_text(rs.envelope_text(env), encoding="utf-8")
    with pytest.raises(rl.ReleaseLogError):
        rl.trusted_measurements(tmp_path, KEYS, now=NOW)


def test_trusted_measurements_by_url_and_from_a_log(tmp_path):
    src = tmp_path / "src"
    synthetic_log(src)
    assert rl.trusted_measurements(BASE, KEYS, now=NOW, get=served_by(src)) == sorted(DPS)
    log = rl.read_log(src, KEYS, now=NOW)
    assert rl.trusted_measurements(log, KEYS, now=NOW) == sorted(DPS)
    for bad in (-1, 366, float("nan"), True, "7"):
        with pytest.raises(ValueError):
            rl.trusted_measurements(log, KEYS, min_age_days=bad, now=NOW)


def test_the_releaser_and_the_helper_share_the_age_rule(tmp_path):
    on = datetime.datetime(2026, 11, 15, 9, 0, tzinfo=datetime.timezone.utc)
    r, _lines, _clock = releaser_log(tmp_path, on, min_days=7)
    assert sorted(r.refresh()) == rl.trusted_measurements(tmp_path, KEYS, min_age_days=7, now=on,
                                                          state=tmp_path / "reader-state.json")


def test_an_unreadable_release_key_is_refused_as_the_commands_other_refusals(tmp_path):
    # It once was SystemExit("--release-key ...") without the
    # "occam-release-log: REFUSED" its other refusals carry. Exit 1 either way.
    bad = tmp_path / "not-a-key.pem"
    bad.write_text("not a key", encoding="utf-8")
    for key in (tmp_path / "absent.pem", bad):
        with pytest.raises(SystemExit) as e:
            rl.main(["verify", "--log", str(tmp_path), "--release-key", str(key)])
        assert str(e.value.code).startswith(f"occam-release-log: REFUSED --release-key {key}: ")
        assert not isinstance(e.value.code, int)    # a message: the interpreter exits 1
