"""A releaser
started with ``--release-log`` read the log at start and then every hour
only, so after each deploy - the decision plane's measurement moved, the new
release statement published minutes later - it refused every claim for up
to an hour ("the measurement ... is none of the ones you accept"). It now
reads the log again at once when the decision plane's genuine evidence
names a measurement it did not accept, at most once every
``FORCED_READ_EVERY`` seconds, every rule of the log kept."""

from __future__ import annotations

import datetime
import pathlib
import sys
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from occam import release_log as rl  # noqa: E402
from occam import share_releaser as sr  # noqa: E402
from occam.signer_evidence import UntrustedMeasurement  # noqa: E402

import test_release_log as trl  # noqa: E402 - the log's fixtures, one place

KEYS, DPS, TIMES, BASE, NOW = trl.KEYS, trl.DPS, trl.TIMES, trl.BASE, trl.NOW
KID = "K" * 43
NEVER = "d4" * 48


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def published_log(tmp_path, n_heads=2, min_days=0, now=NOW, state=None):
    """A log in a bucket whose third statement is not yet under a head, a
    releaser that has read it once (at clock 1000), and its log lines."""
    src = tmp_path / "src"
    trl.synthetic_log(src, n_heads=n_heads)
    get = trl.served_by(src)
    lines, clock, wall = [], Clock(), {"now": now}
    r = sr.ReleaseLog(BASE, KEYS, int(min_days * 86400), log=lines.append, now=lambda: wall["now"], get=get,
                      clock=clock, state=state)
    assert set(r.refresh()) == set(DPS[:n_heads])
    return r, src, get, lines, clock, wall


def publish_third(src):
    """The deploy's release statement published: the head over entry 2."""
    trl._head_over(src, 3, TIMES[2])


def test_rlloglag_a_measurement_published_after_start_is_taken_at_the_next_claim(tmp_path):
    r, src, get, lines, clock, _ = published_log(tmp_path)
    publish_third(src)
    clock.t += sr.FORCED_READ_EVERY  # the window since the start's read is over, not an hour
    assert r.read_now(DPS[2]) is True
    assert set(r.measurements()) == set(DPS)
    said = [x for x in lines if "read again for decision plane " + DPS[2][:16] in x]
    assert len(said) == 1 and "now accepted" in said[0]


def test_rlloglag_a_measurement_never_published_is_still_refused(tmp_path):
    r, src, get, lines, clock, _ = published_log(tmp_path)
    publish_third(src)
    clock.t += 60
    assert r.read_now(NEVER) is False
    assert NEVER not in r.measurements() and set(r.measurements()) == set(DPS)
    assert any("still refused: no statement in the log names it" in x for x in lines)


def test_rlloglag_two_claims_inside_the_window_cost_one_read(tmp_path):
    r, src, get, lines, clock, _ = published_log(tmp_path)
    clock.t += 60
    n0 = len(get.seen)
    assert r.read_now(DPS[2]) is False  # not yet published: one read
    n1 = len(get.seen)
    assert n1 > n0
    publish_third(src)
    clock.t += sr.FORCED_READ_EVERY - 1
    assert r.read_now(DPS[2]) is False  # inside the window: no read, the last read's answer
    assert len(get.seen) == n1
    assert any("not read again" in x for x in lines)
    clock.t += 1
    assert r.read_now(DPS[2]) is True
    assert len(get.seen) > n1


def test_rlloglag_the_polls_read_counts_in_the_window(tmp_path):
    r, src, get, lines, clock, _ = published_log(tmp_path)
    clock.t += 3600
    r.refresh()  # the hourly poll
    n = len(get.seen)
    clock.t += 5
    assert r.read_now(DPS[2]) is False
    assert len(get.seen) == n


def test_rlloglag_a_read_that_fails_keeps_the_previous_set_and_refuses(tmp_path):
    r, src, get, lines, clock, _ = published_log(tmp_path)
    before = r.measurements()

    def down(url):
        raise rl.ReleaseLogError("log", "%s: HTTP 503" % url)
    r.get = down
    clock.t += 60
    assert r.read_now(DPS[2]) is False
    assert r.measurements() == before, "a failed read on demand emptied the set the claims in flight use"
    assert any("the previous set kept" in x and "still refused" in x for x in lines)


def test_rlloglag_a_fork_found_on_demand_still_refuses_everything(tmp_path):
    r, src, get, lines, clock, _ = published_log(tmp_path, n_heads=3)
    trl._fork_entry_2(src)
    clock.t += 60
    assert r.read_now("d4" * 48) is False
    assert r.measurements() == {}
    assert any("no longer extends" in x for x in lines)


def test_rlloglag_the_minimum_age_holds_a_statement_read_on_demand(tmp_path):
    state = tmp_path / "state.json"
    wall0 = datetime.datetime(2026, 11, 15, 9, 0, tzinfo=datetime.timezone.utc)
    r, src, get, lines, clock, wall = published_log(tmp_path, min_days=7, now=wall0, state=state)
    publish_third(src)
    clock.t += 60
    assert r.read_now(DPS[2]) is False
    assert any("held by --min-statement-age" in x for x in lines)
    # Seven days after this releaser first saw it: taken.
    wall["now"] = wall0 + datetime.timedelta(days=7)
    clock.t += 60
    assert r.read_now(DPS[2]) is True


def test_rlloglag_the_read_on_demand_is_bounded(tmp_path, monkeypatch):
    src = tmp_path / "src"
    trl.synthetic_log(src, n_heads=2)
    served = trl.served_by(src)
    clock = Clock()
    timeouts = []

    def https_get(url, timeout=60):
        timeouts.append(timeout)
        clock.t += 7  # a slow bucket
        return served(url)
    monkeypatch.setattr(sr, "release_log_https_get", https_get)
    r = sr.ReleaseLog(BASE, KEYS, 0, log=lambda s: None, now=lambda: NOW, clock=clock)
    assert set(r.refresh()) == set(DPS[:2])
    assert set(timeouts) == {60}, "the poll's read is not the one bounded"
    timeouts.clear()
    publish_third(src)
    clock.t += 60
    assert r.read_now(DPS[2]) is False  # the budget spent before the log is whole
    assert timeouts and max(timeouts) <= sr.FORCED_READ_GET_TIMEOUT
    assert len(timeouts) <= sr.FORCED_READ_BUDGET_SECS // 7 + 1
    assert set(r.measurements()) == set(DPS[:2])


# ── Through the evidence refresh (TeeSigner) ─────────────────────────────


def tee_on(log, monkeypatch, measurement):
    """A TeeSigner whose control plane serves genuine evidence of
    `measurement` (the AMD check stood in for: refused under a trusted list
    that lacks it, as verify_signer_evidence refuses)."""
    def verify(ev, trusted_measurements):
        if measurement not in trusted_measurements:
            raise UntrustedMeasurement(bytes.fromhex(measurement))
        return types.SimpleNamespace(kid=KID, jwk={"kid": KID},
                                     report=types.SimpleNamespace(measurement=bytes.fromhex(measurement)))
    monkeypatch.setattr(sr, "verify_signer_evidence", verify)

    class Tee(sr.TeeSigner):
        def _fetch(self, url):
            return b"{}"

        def refresh(self, kid=None, force=False):
            if force:  # the start: nothing trusted under the new guests yet
                return False
            self.last, self.tried = float("-inf"), {}
            return super().refresh(kid)
    return Tee("https://cp.example/.well-known/signer-evidence", [], False, statements=log)


def test_rlloglag_a_claim_after_a_deploy_is_answered_once_the_statement_is_published(tmp_path, monkeypatch):
    r, src, get, lines, clock, _ = published_log(tmp_path)
    tee = tee_on(r, monkeypatch, DPS[2])
    clock.t += 60
    assert tee.refresh(KID) is False  # the new guests up, their statement not yet published
    assert KID not in tee.keys
    publish_third(src)
    clock.t += sr.FORCED_READ_EVERY
    assert tee.refresh(KID) is True, "the releaser waited for its hourly read"
    assert KID in tee.keys and tee.key_measurement[KID] == DPS[2]


def test_rlloglag_a_decision_plane_no_statement_names_is_refused_through_the_tee(tmp_path, monkeypatch):
    r, src, get, lines, clock, _ = published_log(tmp_path, n_heads=3)
    tee = tee_on(r, monkeypatch, NEVER)
    clock.t += 60
    assert tee.refresh(KID) is False and KID not in tee.keys


def test_rlloglag_two_kids_inside_the_window_cost_one_read(tmp_path, monkeypatch):
    r, src, get, lines, clock, _ = published_log(tmp_path)
    tee = tee_on(r, monkeypatch, DPS[2])
    clock.t += 60
    n0 = len(get.seen)
    assert tee.refresh(KID) is False
    n1 = len(get.seen)
    assert n1 > n0
    assert tee.refresh("Z" * 43) is False
    assert len(get.seen) == n1, "a second claim inside the window read the log again"


def test_rlloglag_trusted_evidence_still_costs_no_read(tmp_path, monkeypatch):
    r, src, get, lines, clock, _ = published_log(tmp_path)
    tee = tee_on(r, monkeypatch, DPS[0])
    clock.t += 60
    n = len(get.seen)
    assert tee.refresh(KID) is True
    assert len(get.seen) == n
