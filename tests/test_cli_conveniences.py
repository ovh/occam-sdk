"""What every console script does the same way: Ctrl-C, ``--insecure``'s
warning, ``--cp`` and ``--client-id`` from the environment, the tenant
spelled ``--tenant`` or ``--tenant-id``, ``--json`` listings; and the
commands' own: ``occam-credential --ca-cert``, ``occam-image``'s Docker
sentences and its ``ValueError``, the public downloads sent again on a
transient failure.
"""

from __future__ import annotations

import argparse
import importlib
import io
import json
import re
import ssl
import sys
import types
import urllib.error
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SDK))

from occam import _cli, _https, credential_cli, keys_cli  # noqa: E402
from occam import image as oi  # noqa: E402
from occam import tenant_signing as ts  # noqa: E402

import test_cli_help as helpcheck  # noqa: E402  - tests/ is on sys.path under pytest

SCRIPTS = helpcheck.console_scripts()
T = "309a58b4-0000-4000-8000-000000000001"
CP = "https://cp.invalid"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for v in (_cli.CP_ENV, _cli.CLIENT_ID_ENV, "OCCAM_CLIENT_SECRET"):
        monkeypatch.delenv(v, raising=False)


class FakeClient:
    """Stands in for OccamClient: records how it was built."""

    built: list[dict] = []
    raise_on_call: BaseException | None = None

    def __init__(self, endpoint, **kw):
        FakeClient.built.append({"endpoint": endpoint, **kw})

    def list_enrolment_credentials(self, tenant=None):
        if FakeClient.raise_on_call is not None:
            raise FakeClient.raise_on_call
        return [{"credential_id": "c1", "tenant_id": tenant}]

    def get_enrolment_policy(self, tenant):
        return {"tenant_id": tenant, "required": False}


@pytest.fixture
def fake_client(monkeypatch):
    FakeClient.built = []
    FakeClient.raise_on_call = None
    monkeypatch.setattr(credential_cli, "OccamClient", FakeClient)
    return FakeClient


# ── Ctrl-C ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_every_console_script_is_interruptible(name):
    module, func = SCRIPTS[name].split(":")
    main = getattr(importlib.import_module(module), func)
    assert getattr(main, "__wrapped__", None) is not None, f"{name}: main is not wrapped by _cli.interruptible"


def test_ctrl_c_in_occam_keys_exits_130_without_a_traceback(monkeypatch, capsys, tmp_path):
    def interrupted(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(ts, "load_key_file", interrupted)
    assert keys_cli.main(["show", str(tmp_path / "k.pem")]) == 130
    err = capsys.readouterr().err
    assert err.strip() == "interrupted" and "Traceback" not in err


def test_ctrl_c_in_occam_credential_exits_130(fake_client, capsys):
    fake_client.raise_on_call = KeyboardInterrupt()
    assert credential_cli.main(["list", "--cp", CP, "--client-id", "occam-acme"]) == 130
    assert capsys.readouterr().err.strip() == "interrupted"


def test_ctrl_c_in_occam_image_exits_130(monkeypatch, capsys):
    def interrupted(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(oi, "list_profiles", interrupted)
    assert oi.main(["profiles"]) == 130
    assert capsys.readouterr().err.strip() == "interrupted"


# ── --insecure ──────────────────────────────────────────────────────────


def test_insecure_prints_one_warning_line(fake_client, capsys):
    assert credential_cli.main(["list", "--cp", CP, "--client-id", "occam-acme", "--insecure"]) == 0
    err = capsys.readouterr().err
    assert err.count(_cli.INSECURE_WARNING) == 1, err
    assert fake_client.built[-1]["verify_tls"] is False


def test_no_warning_without_insecure(fake_client, capsys):
    assert credential_cli.main(["list", "--cp", CP, "--client-id", "occam-acme"]) == 0
    assert _cli.INSECURE_WARNING not in capsys.readouterr().err


def test_insecure_warns_in_doctor_and_k8s_controller(capsys):
    from occam import doctor, k8s_controller

    doctor.main(["--insecure", "--json"])   # no endpoint: one FAIL, after the warning
    k8s_controller.main(["--cp", CP, "--tenant", "not-a-uuid", "--client-id", "c", "--client-secret-file", "s",
                         "--insecure"])
    assert capsys.readouterr().err.count(_cli.INSECURE_WARNING) == 2


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_every_command_with_insecure_calls_the_warning(name):
    module = importlib.import_module(SCRIPTS[name].split(":")[0])
    text = Path(module.__file__).read_text(encoding="utf-8")
    if '"--insecure' in text:   # --insecure, and the share releaser's --insecure-jwks
        assert "warn_insecure(" in text, f"{name} has --insecure and never warns"


def test_share_releaser_insecure_jwks_prints_one_warning_line(tmp_path, capsys):
    from occam import share_releaser as sr

    argv = ["--signer-evidence", "https://cp.invalid/.well-known/signer-evidence",
            "--decision-plane-measurement", "ab" * 48, "--audience", "https://cp.invalid/api",
            "--share", f"disk={tmp_path / 'no-such-share'}"]
    with pytest.raises(OSError):   # the share file does not exist: after the warning, before any fetch
        sr.main(argv + ["--insecure-jwks"])
    assert capsys.readouterr().err.count(_cli.INSECURE_JWKS_WARNING) == 1
    with pytest.raises(OSError):
        sr.main(argv)
    assert _cli.INSECURE_JWKS_WARNING not in capsys.readouterr().err
    # Refused with --ca-cert: no warning first.
    with pytest.raises(SystemExit):
        sr.main(argv + ["--insecure-jwks", "--ca-cert", str(tmp_path / "ca.pem")])
    assert _cli.INSECURE_JWKS_WARNING not in capsys.readouterr().err


# ── occam-credential --ca-cert ──────────────────────────────────────────


def test_credential_passes_ca_cert_to_the_client(fake_client):
    assert credential_cli.main(["list", "--cp", CP, "--client-id", "occam-acme", "--ca-cert", "ca.pem"]) == 0
    assert fake_client.built[-1]["ca_cert"] == "ca.pem" and fake_client.built[-1]["verify_tls"] is True


def test_credential_refuses_ca_cert_with_insecure(fake_client, capsys):
    rc = credential_cli.main(["list", "--cp", CP, "--client-id", "occam-acme", "--ca-cert", "ca.pem", "--insecure"])
    assert rc == 1 and fake_client.built == []
    assert _cli.INSECURE_AND_CA_CERT in capsys.readouterr().err


def test_image_uses_the_same_refusal_sentence():
    with pytest.raises(oi.ImageError) as e:
        oi._tls(argparse.Namespace(insecure=True, ca_cert="ca.pem"))
    assert str(e.value) == _cli.INSECURE_AND_CA_CERT


def _refused_both(name, capsys):
    """Run ``name`` with --insecure and --ca-cert: (exit status, stderr)."""
    from occam import doctor, firmware, k8s, k8s_controller

    both = ["--insecure", "--ca-cert", "ca.pem"]
    if name == "occam-doctor":
        with pytest.raises(SystemExit) as e:
            doctor.main(["--cp", CP, *both])
        return e.value.code, capsys.readouterr().err
    rc = {
        "occam-image": lambda: oi.main(["register", "no-such-out", "--cp", CP, "--client-id", "c",
                                        "--client-secret-file", "s", "--key", "k", "--policies", "p", *both]),
        "occam-k8s": lambda: k8s.main(["status", "--pool", "no-such-pool", "--client-secret-file", "s",
                                       "--client-id", "c", *both]),
        "occam-k8s-controller": lambda: k8s_controller.main(["--cp", CP, "--tenant", T, "--client-id", "c",
                                                             "--client-secret-file", "s", *both]),
        "occam-firmware": lambda: firmware.main(["list", "--cp", CP, *both]),
        "occam-credential": lambda: credential_cli.main(["list", "--cp", CP, "--client-id", "c", *both]),
    }[name]()
    return rc, capsys.readouterr().err


@pytest.mark.parametrize("name", ["occam-credential", "occam-doctor", "occam-firmware", "occam-image", "occam-k8s",
                                  "occam-k8s-controller"])
def test_insecure_with_ca_cert_is_one_sentence_and_no_warning(name, capsys):
    rc, err = _refused_both(name, capsys)
    assert rc != 0, (name, err)
    assert _cli.INSECURE_AND_CA_CERT in err, (name, err)
    assert _cli.INSECURE_WARNING not in err, f"{name} warns before it refuses"


def test_doctor_refuses_both_before_any_check(monkeypatch, capsys):
    from occam import doctor

    monkeypatch.setattr(doctor, "check_setup", lambda *a, **k: pytest.fail("a check ran"))
    with pytest.raises(SystemExit) as e:
        doctor.main(["--cp", CP, "--insecure", "--ca-cert", "ca.pem", "--json"])
    assert e.value.code == 2 and capsys.readouterr().out == ""


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_no_command_writes_its_own_insecure_and_ca_cert_sentence(name):
    module = importlib.import_module(SCRIPTS[name].split(":")[0])
    text = Path(module.__file__).read_text(encoding="utf-8")
    if '"--insecure"' in text and '"--ca-cert"' in text:
        assert "INSECURE_AND_CA_CERT" in text, f"{name} refuses --insecure with --ca-cert in its own words"


# ── the environment ─────────────────────────────────────────────────────


def test_cp_and_client_id_from_the_environment(fake_client, monkeypatch):
    monkeypatch.setenv(_cli.CP_ENV, CP)
    monkeypatch.setenv(_cli.CLIENT_ID_ENV, "occam-acme")
    assert credential_cli.main(["list"]) == 0
    assert fake_client.built[-1]["endpoint"] == CP and fake_client.built[-1]["client_id"] == "occam-acme"


def test_the_command_line_wins_over_the_environment(fake_client, monkeypatch):
    monkeypatch.setenv(_cli.CP_ENV, "https://other.invalid")
    monkeypatch.setenv(_cli.CLIENT_ID_ENV, "occam-other")
    assert credential_cli.main(["list", "--cp", CP, "--client-id", "occam-acme"]) == 0
    assert fake_client.built[-1]["endpoint"] == CP and fake_client.built[-1]["client_id"] == "occam-acme"


def test_cp_and_client_id_still_required_without_either(fake_client, capsys):
    with pytest.raises(SystemExit):
        credential_cli.main(["list"])
    err = capsys.readouterr().err
    assert "--cp" in err and "--client-id" in err


def test_a_value_from_the_environment_is_said_on_stderr(fake_client, monkeypatch, capsys):
    monkeypatch.setenv(_cli.CP_ENV, CP)
    monkeypatch.setenv(_cli.CLIENT_ID_ENV, "occam-acme")
    assert credential_cli.main(["list"]) == 0
    captured = capsys.readouterr()
    assert f"control plane from OCCAM_CP: {CP}" in captured.err.splitlines()
    assert "client id from OCCAM_CLIENT_ID: occam-acme" in captured.err.splitlines()
    assert "OCCAM_" not in captured.out


def test_a_value_on_the_command_line_is_not_said(fake_client, monkeypatch, capsys):
    monkeypatch.setenv(_cli.CP_ENV, "https://other.invalid")
    monkeypatch.setenv(_cli.CLIENT_ID_ENV, "occam-other")
    assert credential_cli.main(["list", "--cp", CP, "--client-id", "occam-acme"]) == 0
    assert "from OCCAM_" not in capsys.readouterr().err
    # One of the two from the variable: that one alone is said.
    assert credential_cli.main(["list", "--cp", CP]) == 0
    err = capsys.readouterr().err
    assert "client id from OCCAM_CLIENT_ID: occam-other" in err and "control plane from" not in err


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_every_command_reading_the_variables_says_so(name):
    module = importlib.import_module(SCRIPTS[name].split(":")[0])
    text = Path(module.__file__).read_text(encoding="utf-8")
    if re.search(r"_cli\.(cp_option|require_client_id|client_id_option|env_default)\(", text):
        assert "say_env_defaults(" in text, f"{name} reads OCCAM_CP or OCCAM_CLIENT_ID and never says so"


def test_the_help_names_the_variables():
    text = credential_cli.build_parser()._subparsers._group_actions[0].choices["list"].format_help()
    assert _cli.CP_ENV in text and _cli.CLIENT_ID_ENV in text


@pytest.mark.parametrize("argv", [
    ["register", "out", "--client-secret-file", "s", "--key", "k", "--policies", "p"],
])
def test_image_register_takes_both_from_the_environment(argv, monkeypatch):
    monkeypatch.setenv(_cli.CP_ENV, CP)
    monkeypatch.setenv(_cli.CLIENT_ID_ENV, "occam-acme")
    a = oi._parser().parse_args(argv)
    assert (a.cp, a.client_id) == (CP, "occam-acme")


# ── --tenant and --tenant-id ────────────────────────────────────────────


def test_tenant_aliases(monkeypatch):
    from occam import doctor, k8s

    assert credential_cli.build_parser().parse_args(
        ["policy", "--cp", CP, "--client-id", "c", "--tenant-id", T]).tenant == T
    assert oi._parser().parse_args(
        ["register", "o", "--cp", CP, "--client-id", "c", "--client-secret-file", "s", "--key", "k",
         "--policies", "p", "--tenant", T]).tenant_id == T
    assert doctor._parser().parse_args(["--tenant-id", T]).tenant == T
    p = helpcheck.parser_of("occam.k8s:main", monkeypatch)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", argparse.ArgumentParser.parse_args)
    assert p.parse_args(["status", "--pool", "x", "--client-secret-file", "s", "--client-id", "c",
                         "--tenant", T]).tenant_id == T
    assert k8s is not None


def test_image_build_keeps_tenant_alone():
    # --tenant of build is the tenant measured into the image: no alias.
    with pytest.raises(SystemExit):
        oi._parser().parse_args(["build", "--tenant-id", T])


# ── --json ──────────────────────────────────────────────────────────────


def test_keys_show_json(tmp_path, capsys):
    key = ts.generate_key()
    path = tmp_path / "k.pem"
    path.write_bytes(ts.private_key_pem(key))
    assert keys_cli.main(["show", str(path), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"public_key_sec1": ts.public_sec1_hex(key), "signer_thumbprint": ts.signer_thumbprint(key)}


def test_credential_list_and_policy_json(fake_client, capsys):
    assert credential_cli.main(["list", "--cp", CP, "--client-id", "c", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["credential_id"] == "c1"
    assert credential_cli.main(["policy", "--cp", CP, "--client-id", "c", "--tenant", T, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["tenant_id"] == T


def test_image_profiles_json(capsys):
    assert oi.main(["profiles", "--json"]) == 0
    profiles = json.loads(capsys.readouterr().out)
    assert profiles and all("name" in p and "tee" in p for p in profiles)
    assert [p["name"] for p in profiles] == [p["name"] for p in oi.list_profiles()]
    assert all("tdx_launch_problem" in p for p in profiles if p["tee"] == "TDX")


@pytest.mark.parametrize("records,rc", [
    ([("PASS", "root hash", ""), ("PASS", "measurement", "")], 0),
    ([("PASS", "root hash", ""), ("FAIL", "measurement", "differs")], 1),
])
def test_image_verify_json_keeps_the_exit_code(records, rc, monkeypatch, capsys):
    monkeypatch.setattr(oi, "verify", lambda *_a, **_k: records)
    assert oi.main(["verify", "out", "--json"]) == rc
    assert json.loads(capsys.readouterr().out) == [{"status": s, "name": n, "detail": d} for s, n, d in records]


# ── occam-image: ValueError, Docker ─────────────────────────────────────


def test_image_main_says_a_value_error(monkeypatch, capsys):
    def bad(*_a, **_k):
        raise ValueError("a profile that does not parse")

    monkeypatch.setattr(oi, "list_profiles", bad)
    assert oi.main(["profiles"]) == 1
    err = capsys.readouterr().err
    assert "STOPPED: a profile that does not parse" in err and "Traceback" not in err


def test_docker_not_on_path_is_a_sentence():
    with pytest.raises(oi.ImageError, match=r"no-such-docker-occam not found on PATH: install Docker or pass "
                                            r"--docker"):
        oi.check_docker("no-such-docker-occam")


def test_a_test_run_is_not_held_to_path():
    oi.check_docker("no-such-docker-occam", run=lambda *a, **k: None)


def _inspect(rc, out="", err=""):
    return lambda *_a, **_k: types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def test_digest_read():
    assert oi.container_digest(["docker", "image", "inspect", "x"], "x", _inspect(0, "sha256:ab\n")) == "sha256:ab"


@pytest.mark.parametrize("err", [
    "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
    "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock",
    "error during connect: this error may indicate that the docker daemon is not running",
])
def test_docker_unreachable_is_said(err):
    with pytest.raises(oi.ImageError) as e:
        oi.container_digest(["docker", "image", "inspect", "x"], "x", _inspect(1, err=err + "\n"))
    assert str(e.value).startswith("Docker is not running or not reachable") and err in str(e.value)
    assert "--build-container" not in str(e.value)


def test_no_such_image_names_dockers_words():
    err = "Error response from daemon: No such image: occam-image-builder:1"
    with pytest.raises(oi.ImageError) as e:
        oi.container_digest(["docker", "image", "inspect", "x"], "x", _inspect(1, err=err))
    assert "build it with --build-container" in str(e.value) and err in str(e.value)


# ── the public downloads, sent again ────────────────────────────────────


@pytest.fixture
def no_wait(monkeypatch):
    waits = []
    monkeypatch.setattr(_https, "_sleep", waits.append)
    return waits


def _http_error(code):
    return urllib.error.HTTPError("https://x.invalid/", code, "x", {}, io.BytesIO(b""))


def test_retrying_on_no_answer_and_503(no_wait):
    seen = iter([urllib.error.URLError(ConnectionRefusedError()), _http_error(503), "body"])

    def call():
        v = next(seen)
        if isinstance(v, BaseException):
            raise v
        return v

    assert _https.retrying(call) == "body"
    assert no_wait == list(_https.RETRY_WAITS)


@pytest.mark.parametrize("exc", [_http_error(404), _http_error(500), urllib.error.URLError("redirect refused"),
                                 _https.TooLarge("big"),
                                 urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed")),
                                 urllib.error.URLError(ssl.SSLError(1, "handshake failure")),
                                 ssl.SSLError(1, "handshake failure")])
def test_no_retry_on_a_final_answer(exc, no_wait):
    calls = []

    def call():
        calls.append(1)
        raise exc

    with pytest.raises(OSError):
        _https.retrying(call)
    assert len(calls) == 1 and no_wait == []


def test_the_last_transient_error_is_raised(no_wait):
    calls = []

    def call():
        calls.append(1)
        raise _http_error(502)

    with pytest.raises(urllib.error.HTTPError):
        _https.retrying(call)
    assert len(calls) == 3


def test_agent_package_download_is_sent_again(monkeypatch, no_wait):
    from occam import agent_package

    answers = iter([(504, b""), (200, b"deb")])
    monkeypatch.setattr(_https, "fetch", lambda url, **kw: next(answers))
    assert agent_package._get("https://cp.invalid/agent/x", context=None, limit=10) == b"deb"
    assert no_wait == [_https.RETRY_WAITS[0]]


def test_agent_package_404_is_not_sent_again(monkeypatch, no_wait):
    from occam import agent_package

    calls = []
    monkeypatch.setattr(_https, "fetch", lambda url, **kw: calls.append(url) or (404, b""))
    with pytest.raises(agent_package.PackageError, match="answered 404"):
        agent_package._get("https://cp.invalid/agent/x", context=None, limit=10)
    assert len(calls) == 1


def test_dp_bundle_get_is_sent_again(monkeypatch, no_wait):
    from occam import dp_bundle as db

    seen = iter([_http_error(503), io.BytesIO(b"manifest")])

    def opened(url, timeout):
        v = next(seen)
        if isinstance(v, BaseException):
            raise v
        return v

    monkeypatch.setattr(db, "open_https", opened)
    assert db._https_get("https://bucket.invalid/x").read() == b"manifest"


def test_release_log_get_is_sent_again(monkeypatch, no_wait):
    from occam import release_log as rl

    seen = iter([urllib.error.URLError(TimeoutError()), io.BytesIO(b"entry")])

    def opened(url, timeout):
        v = next(seen)
        if isinstance(v, BaseException):
            raise v
        return v

    monkeypatch.setattr(_https, "open_https", opened)
    assert rl._https_get("https://log.invalid/release-log/entries/000000.dsse.json") == b"entry"


def test_release_log_404_is_absent_at_once(monkeypatch, no_wait):
    from occam import release_log as rl

    calls = []

    def opened(url, timeout):
        calls.append(url)
        raise _http_error(404)

    monkeypatch.setattr(_https, "open_https", opened)
    with pytest.raises(rl.FetchAbsent):
        rl._https_get("https://log.invalid/x")
    assert len(calls) == 1
