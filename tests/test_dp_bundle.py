"""occam.dp_bundle: the decision plane's launch bundle."""
from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import dp_bundle as db  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

M = "ab" * 48
C = "c" * 40
APPEND = "console=ttyS0 rdinit=/init panic=-1"


def _build(tmp: Path) -> Path:
    (tmp / "vmlinuz").write_bytes(b"kernel")
    (tmp / "initrd.img").write_bytes(b"archive")
    (tmp / "OVMF.fd").write_bytes(b"ovmf")
    env = tmp / "decision-plane.env"
    env.write_text("# Built 2026-10-30T00:00:00Z.\n"
                   f"DP_KERNEL={tmp / 'vmlinuz'}\nDP_INITRD={tmp / 'initrd.img'}\nDP_APPEND={APPEND}\n"
                   "DP_GUEST_NET=192.168.100.0/24\nDP_REGION=eu-west-gra\nDP_ISSUER=https://x/realms/occam\n"
                   f"DP_ARCHIVE_SHA256={db.sha256(tmp / 'initrd.img')}\nDP_ADMIN_JWKS_SHA256={'a' * 64}\n",
                   encoding="utf-8")
    return env


def _bundle(tmp: Path) -> Path:
    return db.make(_build(tmp), tmp / "OVMF.fd", M, C, tmp / "out")


def _run(answer: str, rc: int = 0, calls: list | None = None):
    def run(argv, **_k):
        if calls is not None:
            calls.append(argv)
        return subprocess.CompletedProcess(argv, rc, stdout=answer + "\n", stderr="boom")
    return run


def test_make_writes_the_three_measured_files_named_by_the_measurement(tmp_path):
    d = _bundle(tmp_path)
    assert d == tmp_path / "out" / M
    assert sorted(p.name for p in d.iterdir()) == ["OVMF.fd", "SHA256SUMS", "initrd.img", "manifest.json", "vmlinuz"]
    m = db.load(d)
    assert m["launch"] == {"mode": "snp", "vcpus": 2, "vcpu_type": "EPYC-v4", "cmdline": APPEND, "kernel_hashes": True}
    assert m["recorded"]["DP_ADMIN_JWKS_SHA256"] == "a" * 64
    assert (d / "SHA256SUMS").read_text().splitlines()[0].endswith("  OVMF.fd")
    assert db.make(tmp_path / "decision-plane.env", tmp_path / "OVMF.fd", M, C, tmp_path / "out") == d


@pytest.mark.parametrize("change,needle", [
    (lambda t: {"measurement": M[:-2]}, "96 lowercase hex"),
    (lambda t: {"measurement": M.upper()}, "96 lowercase hex"),
    (lambda t: {"commit": "c" * 39}, "40-hex"),
])
def test_make_refuses_a_malformed_measurement_or_commit(tmp_path, change, needle):
    env = _build(tmp_path)
    kw = {"measurement": M, "commit": C, **change(tmp_path)}
    with pytest.raises(db.BundleError, match=needle):
        db.make(env, tmp_path / "OVMF.fd", kw["measurement"], kw["commit"], tmp_path / "out")


def test_make_keeps_the_first_bundle_when_only_the_commit_differs(tmp_path):
    d = _bundle(tmp_path)
    first = (d / "manifest.json").read_bytes()
    assert db.make(tmp_path / "decision-plane.env", tmp_path / "OVMF.fd", M, "d" * 40, tmp_path / "out") == d
    assert (d / "manifest.json").read_bytes() == first
    assert db.load(d)["commit"] == C
    (tmp_path / "OVMF.fd").write_bytes(b"another ovmf")
    with pytest.raises(db.BundleError, match="holds another bundle"):
        db.make(tmp_path / "decision-plane.env", tmp_path / "OVMF.fd", M, "d" * 40, tmp_path / "out")


def test_make_refuses_a_debug_firmware_a_rebuilt_archive_and_another_bundle(tmp_path):
    env = _build(tmp_path)
    (tmp_path / "DEBUG_GCC").mkdir()
    (tmp_path / "DEBUG_GCC" / "OVMF.fd").write_bytes(b"ovmf")
    with pytest.raises(db.BundleError, match="DEBUG firmware"):
        db.make(env, tmp_path / "DEBUG_GCC" / "OVMF.fd", M, C, tmp_path / "out")
    d = db.make(env, tmp_path / "OVMF.fd", M, C, tmp_path / "out")
    (tmp_path / "vmlinuz").write_bytes(b"another kernel")
    with pytest.raises(db.BundleError, match="holds another bundle"):
        db.make(env, tmp_path / "OVMF.fd", M, C, tmp_path / "out")
    (tmp_path / "initrd.img").write_bytes(b"rebuilt")
    with pytest.raises(db.BundleError, match="not the archive the build recorded"):
        db.make(env, tmp_path / "OVMF.fd", "cd" * 48, C, tmp_path / "out")
    env.write_text("DP_KERNEL=/k\n", encoding="utf-8")
    with pytest.raises(db.BundleError, match="records no DP_INITRD"):
        db.make(env, tmp_path / "OVMF.fd", "cd" * 48, C, tmp_path / "out")
    assert [p.name for p in (tmp_path / "out").iterdir()] == [d.name]


def test_verify_recomputes_with_sev_snp_measure(tmp_path):
    d = _bundle(tmp_path)
    calls: list = []
    lines = db.verify(d, M, "sev-snp-measure", run=_run(M.upper(), calls=calls))
    assert lines[-1].startswith(f"ok  measurement {M}") and "the one you pin" in lines[-1]
    argv = calls[-1]
    assert argv[1:4] == ["--mode", "snp", "--vcpus=2"] and "--vcpu-type=EPYC-v4" in argv
    assert argv[-1] == f"--append={APPEND}" and "--output-format=hex" in argv


@pytest.mark.parametrize("pinned,answer,rc,needle", [
    (M, "cd" * 48, 0, "sev-snp-measure computes"),
    (M, "", 1, "sev-snp-measure failed"),
    ("ef" * 48, M, 0, "another decision plane"),
])
def test_verify_refuses(tmp_path, pinned, answer, rc, needle):
    d = _bundle(tmp_path)
    with pytest.raises(db.BundleError, match=needle):
        db.verify(d, pinned, "x", run=_run(answer, rc))


def test_verify_refuses_a_file_changed_and_a_manifest_without_the_firmware(tmp_path):
    d = _bundle(tmp_path)
    (d / "vmlinuz").write_bytes(b"kernel!")
    with pytest.raises(db.BundleError, match="vmlinuz: SHA-256"):
        db.verify(d, None, "x", run=_run(M))
    m = json.loads((d / "manifest.json").read_text())
    m["files"].pop("OVMF.fd")
    (d / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(db.BundleError, match="not OVMF.fd"):
        db.load(d)


def _served(d: Path, **override):
    files = {p.name: p.read_bytes() for p in d.iterdir()}
    files.update(override)
    seen = []

    def get(url):
        seen.append(url)
        name = url.rsplit("/", 1)[-1]
        assert url == f"https://bucket.example/dp/{M}/{name}"
        if name not in files:
            raise db.BundleError(f"{url}: HTTP 404")
        return io.BytesIO(files[name])
    return get, seen


def test_fetch_downloads_and_holds_each_file_to_the_manifest(tmp_path):
    d = _bundle(tmp_path)
    get, seen = _served(d)
    got = db.fetch("https://bucket.example/dp/", M, tmp_path / "got", get=get)
    assert got == tmp_path / "got" / M
    assert [u.rsplit("/", 1)[-1] for u in seen] == ["manifest.json", "OVMF.fd", "initrd.img", "vmlinuz"]
    for name in db.FILES + ("manifest.json", "SHA256SUMS"):
        assert (got / name).read_bytes() == (d / name).read_bytes(), name
    assert db.verify(got, M, "x", run=_run(M))[-1].startswith("ok  measurement")


@pytest.mark.parametrize("override,needle", [
    ({"vmlinuz": b"kernal"}, "SHA-256"),
    ({"vmlinuz": b"kernel and more"}, "more than 6 bytes"),
    ({"vmlinuz": b"kerne"}, "5 bytes"),
])
def test_fetch_refuses_a_file_other_than_the_manifests(tmp_path, override, needle):
    get, _ = _served(_bundle(tmp_path), **override)
    with pytest.raises(db.BundleError, match=needle):
        db.fetch("https://bucket.example/dp", M, tmp_path / "got", get=get)
    assert not (tmp_path / "got" / M).exists() and list((tmp_path / "got").iterdir()) == []


def test_fetch_refuses_a_manifest_for_another_measurement_or_malformed(tmp_path):
    d = _bundle(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    get, _ = _served(d, **{"manifest.json": json.dumps({**m, "measurement": "cd" * 48}).encode()})
    with pytest.raises(db.BundleError, match="is for cdcd"):
        db.fetch("https://bucket.example/dp", M, tmp_path / "got", get=get)
    get, _ = _served(d, **{"manifest.json": json.dumps({**m, "launch": {"mode": "snp"}}).encode()})
    with pytest.raises(db.BundleError, match="launch is incomplete"):
        db.fetch("https://bucket.example/dp", M, tmp_path / "got", get=get)
    get, _ = _served(d, **{"manifest.json": b"x" * (db.MAX_MANIFEST + 1)})
    with pytest.raises(db.BundleError, match="more than"):
        db.fetch("https://bucket.example/dp", M, tmp_path / "got", get=get)


def test_fetch_takes_https_only_and_never_overwrites(tmp_path):
    with pytest.raises(db.BundleError, match="https only"):
        db._https_get("http://bucket.example/x")
    d = _bundle(tmp_path)
    get, _ = _served(d)
    db.fetch("https://bucket.example/dp", M, tmp_path / "got", get=get)
    with pytest.raises(db.BundleError, match="exists"):
        db.fetch("https://bucket.example/dp", M, tmp_path / "got", get=get)


def test_the_command_line_and_its_entry_point(tmp_path, capsys):
    d = _bundle(tmp_path)
    assert db.main(["command", str(d)]) == 0
    assert capsys.readouterr().out.startswith("sev-snp-measure --mode snp --vcpus=2")
    root = Path(__file__).resolve().parents[1]
    assert 'occam-dp-bundle = "occam.dp_bundle:main"' in (root / "pyproject.toml").read_text(encoding="utf-8")


# ── TRANSPARENCY: the control plane's record ───────────────────────────────

FIXTURE = VECTOR_DIR / "dp_bundle_manifest.json"


def test_the_manifest_rules_are_the_fixtures_api_gw_reads_too():
    f = json.loads(FIXTURE.read_text(encoding="utf-8"))
    for case in f["accepted"]:
        assert db.manifest_problem(json.loads(case["text"])) is None, case["name"]
    refused = [c for c in f["refused"] if c["name"] not in ("not JSON", "an array", "a manifest over 64 KiB")]
    assert len(refused) >= 15
    for case in refused:
        problem = db.manifest_problem(json.loads(case["text"]))
        assert problem is not None and case["reason"] in problem, (case["name"], problem)


@pytest.mark.parametrize("change,needle", [
    (lambda m: m["launch"].update(vcpus=0), "vCPUs, 1 to 255"),
    (lambda m: m["launch"].update(vcpus=256), "vCPUs, 1 to 255"),
    (lambda m: m["launch"].update(cmdline="a" * 4097), "too long"),
    (lambda m: m["launch"].update(vcpu_type="E" * 65), "too long"),
])
def test_the_launch_is_bounded(tmp_path, change, needle):
    m = json.loads((_bundle(tmp_path) / "manifest.json").read_text())
    change(m)
    assert needle in db.manifest_problem(m)


def _record(d: Path, **over):
    m = json.loads((d / "manifest.json").read_text())
    rec = {"measurement": M, "url": f"https://bucket.example/dp/{M}/", "manifest": m,
           "manifest_sha256": db.sha256(d / "manifest.json"), "commit": C,
           "recorded_at": "2026-10-30T00:00:00Z", "in_service": True}
    rec.update(over)
    return rec


def _cp(rec, files_get=None, seen=None):
    def get(url):
        if seen is not None:
            seen.append(url)
        if url.startswith("https://cp.example/"):
            assert url.startswith("https://cp.example/api" + db.WELL_KNOWN)
            return io.BytesIO(json.dumps(rec).encode())
        return files_get(url)
    return get


def test_discover_reads_the_record_of_the_decision_plane_in_service(tmp_path):
    d = _bundle(tmp_path)
    seen: list = []
    rec = db.discover("https://cp.example/api", get=_cp(_record(d), seen=seen))
    assert rec["measurement"] == M and db.base_of(rec) == "https://bucket.example/dp"
    assert seen == ["https://cp.example/api/.well-known/decision-plane-bundle"]
    db.discover("https://cp.example/api", M, get=_cp(_record(d), seen=seen))
    assert seen[-1].endswith(f"?measurement={M}")


@pytest.mark.parametrize("over,asked,needle", [
    ({"measurement": "cd" * 48}, M, "answered the record of cdcd"),
    ({"url": "http://bucket.example/dp/" + M + "/"}, None, "is not https://"),
    ({"url": "https://bucket.example/dp/other/"}, None, "is not https://"),
    ({"manifest": {"schema": "x"}}, None, "the recorded manifest"),
    ({"measurement": "AB" * 48}, None, "96-hex"),
])
def test_discover_refuses_a_record_that_does_not_hold(tmp_path, over, asked, needle):
    with pytest.raises(db.BundleError, match=needle):
        db.discover("https://cp.example/api", asked, get=_cp(_record(_bundle(tmp_path), **over)))


def test_discover_refuses_a_record_whose_manifest_names_another_measurement(tmp_path):
    d = _bundle(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    other = {**m, "measurement": "cd" * 48}
    with pytest.raises(db.BundleError, match="is for cdcd"):
        db.discover("https://cp.example/api", get=_cp(_record(d, manifest=other)))


def test_fetch_from_the_control_plane_and_the_value_you_pin(tmp_path, monkeypatch, capsys):
    d = _bundle(tmp_path)
    files_get, _ = _served(d)
    monkeypatch.setattr(db, "_https_get", _cp(_record(d), files_get))
    assert db.main(["fetch", "--cp", "https://cp.example/api", "--measurement", M, "--out", str(tmp_path / "a"),
                    "--sev-snp-measure", "x"]) in (0, 1)
    out = capsys.readouterr().out
    assert f"the control plane records https://bucket.example/dp/{M}/" in out
    assert "WARNING" not in out
    db.main(["fetch", "--cp", "https://cp.example/api", "--out", str(tmp_path / "b"), "--sev-snp-measure", "x"])
    assert "WARNING: no --measurement" in capsys.readouterr().out
    assert (tmp_path / "b" / M / "manifest.json").read_bytes() == (d / "manifest.json").read_bytes()
    assert db.main(["fetch", "--base-url", "https://bucket.example/dp", "--out", str(tmp_path / "c")]) == 1
    assert "--base-url needs --measurement" in capsys.readouterr().err


def test_fetch_from_the_control_plane_holds_the_manifest_to_the_record(tmp_path, monkeypatch, capsys):
    # TRANSPARENCY (the lot's verification): the bucket's manifest must be the
    # bytes the control plane recorded, digest and content, before any file.
    d = _bundle(tmp_path)
    rec = _record(d)
    get, seen = _served(d)
    assert db.fetch("https://bucket.example/dp", M, tmp_path / "ok", get=get, record=rec).is_dir()
    m = json.loads((d / "manifest.json").read_text())
    for name, over in [("digest", {"manifest_sha256": "0" * 64}),
                       ("content", {"manifest": {**m, "commit": "f" * 40}})]:
        get, seen = _served(d)
        with pytest.raises(db.BundleError, match="not the manifest the control plane recorded"):
            db.fetch("https://bucket.example/dp", M, tmp_path / name, get=get, record=_record(d, **over))
        assert [u.rsplit("/", 1)[-1] for u in seen] == ["manifest.json"], name
    # The same bytes re-served otherwise are refused by fetch --cp too.
    files_get, _ = _served(d, **{"manifest.json": (d / "manifest.json").read_bytes() + b" "})
    monkeypatch.setattr(db, "_https_get", _cp(rec, files_get))
    assert db.main(["fetch", "--cp", "https://cp.example/api", "--measurement", M, "--out", str(tmp_path / "cp"),
                    "--sev-snp-measure", "x"]) == 1
    assert "not the manifest the control plane recorded" in capsys.readouterr().err


def test_the_record_body_is_the_manifest_as_written(tmp_path):
    d = _bundle(tmp_path)
    m, body = db.record_body(d, f"https://bucket.example/dp/{M}/")
    assert m == M and body == {"manifest_json": (d / "manifest.json").read_text(encoding="utf-8"),
                               "url": f"https://bucket.example/dp/{M}/"}
    for bad in ("http://bucket.example/dp/" + M + "/", "https://bucket.example/dp/" + M):
        with pytest.raises(db.BundleError, match="ending"):
            db.record_body(d, bad)


def test_the_measure_tool_is_found_beside_the_interpreter_first(tmp_path, monkeypatch):
    """A venv started by its full path is not on PATH: its sev-snp-measure
    is beside its python."""
    venv_bin = tmp_path / "venv-bin"
    venv_bin.mkdir()
    tool = venv_bin / ("sev-snp-measure.exe" if sys.platform == "win32" else "sev-snp-measure")
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(venv_bin / "python"))
    monkeypatch.setattr(db.shutil, "which", lambda _name: "/on/path/sev-snp-measure")
    assert db.default_measure_tool() == str(tool)
    tool.unlink()
    assert db.default_measure_tool() == "/on/path/sev-snp-measure"
    monkeypatch.setattr(db.shutil, "which", lambda _name: None)
    assert db.default_measure_tool() == "sev-snp-measure"


def test_command_names_the_tool_it_is_given(tmp_path, capsys):
    # `command` once took no --sev-snp-measure, which fetch and verify
    # take; the printed command names the given tool, the bare name by default.
    d = _bundle(tmp_path)
    assert db.main(["command", str(d), "--sev-snp-measure", "/opt/snp-measure/bin/sev-snp-measure"]) == 0
    assert capsys.readouterr().out.startswith("/opt/snp-measure/bin/sev-snp-measure --mode snp --vcpus=2")
    assert db.main(["command", str(d)]) == 0
    assert capsys.readouterr().out.startswith("sev-snp-measure --mode snp --vcpus=2")
