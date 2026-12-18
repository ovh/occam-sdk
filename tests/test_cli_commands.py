"""The console scripts as a user meets them: ``--version``, the program name,
a description and examples under every command, the examples parsed by the
command's own parser, ``--client-id`` required; and the three commands that
replaced repository scripts: ``occam-agent fetch``, ``occam-secret``,
``occam-keys``.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import io
import json
import lzma
import os
import re
import shlex
import subprocess
import sys
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

SDK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SDK))

import occam  # noqa: E402
from occam import _cli, agent_package, keys_cli, secret_cli  # noqa: E402
from occam import tenant_signing as ts  # noqa: E402
from occam._cli_examples import EXAMPLES  # noqa: E402
from occam.errors import VerificationError  # noqa: E402

import test_cli_help as helpcheck  # noqa: E402  - tests/ is on sys.path under pytest

SCRIPTS = helpcheck.console_scripts()
REAL_PARSE = argparse.ArgumentParser.parse_args


def parser(name: str, monkeypatch) -> argparse.ArgumentParser:
    return helpcheck.parser_of(SCRIPTS[name], monkeypatch)


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_every_console_script_has_a_version(name, monkeypatch, capsys):
    p = parser(name, monkeypatch)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", REAL_PARSE)
    with pytest.raises(SystemExit) as e:
        p.parse_args(["--version"])
    assert e.value.code == 0
    out = capsys.readouterr().out
    # The SDK's version, whatever the command: a component with a version of
    # its own (the image builder) names it apart, after the SDK's.
    assert out.startswith(f"{name} {occam.__version__}"), out


def test_occam_image_names_the_sdk_version_and_the_builders_apart(monkeypatch, capsys):
    from occam import image as oi

    p = parser("occam-image", monkeypatch)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", REAL_PARSE)
    with pytest.raises(SystemExit):
        p.parse_args(["--version"])
    assert capsys.readouterr().out.strip() == f"occam-image {occam.__version__} (builder {oi.TOOL_VERSION})"
    assert oi.TOOL_VERSION != occam.__version__


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_every_command_names_itself_describes_itself_and_shows_examples(name, monkeypatch):
    p = parser(name, monkeypatch)
    assert p.prog == name
    problems = []
    for path, sub in _cli.walk(p, name):
        if not sub.prog.startswith(name):
            problems.append(f"{path}: prog {sub.prog!r}")
        desc = (sub.description or "").strip()
        if not desc or not desc.endswith((".", ")")):
            problems.append(f"{path}: description {desc[:60]!r} is missing or cut")
        if not (sub.epilog or "").startswith("examples:"):
            problems.append(f"{path}: no examples")
    assert not problems, "\n".join(problems)


def test_python_m_shows_the_console_scripts_name():
    done = subprocess.run([sys.executable, "-m", "occam.share_releaser", "--help"], capture_output=True, text=True,
                          env={"PYTHONPATH": str(SDK), **_env()}, timeout=60, check=False)
    assert done.stdout.startswith("usage: occam-share-releaser"), done.stdout[:200] + done.stderr


def _env():
    import os

    return {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}


PLACEHOLDERS = {
    "<domain>": "cp.example.net", "<tenant>": "0195a3c4-0000-7000-8000-00000000000a", "<customer>": "acme",
    "<96-hex>": "ab" * 48, "<64-hex>": "ab" * 32, "<40-hex>": "ab" * 20, "<id>": "0195a3c4-0000-7000-8000-00000000000b",
    "<thumbprint>": "A" * 43, "<node>": "occam-image-0123456789ab-01234567", "<gateway>": "gw.example.net",
    "<log-address>": "log.example.net",
}


def _argv(example: str) -> list[str]:
    for k, v in PLACEHOLDERS.items():
        example = example.replace(k, v)
    assert "<" not in example, f"an unknown placeholder in {example!r}"
    return shlex.split(example)


def _examples():
    for path, examples in EXAMPLES.items():
        for e in examples:
            yield path, e


@pytest.mark.parametrize("path,example", list(_examples()))
def test_every_example_parses(path, example, monkeypatch):
    argv = _argv(example)
    name = path.split()[0]
    assert argv[0] == name, f"{example!r} does not start with {name}"
    if name not in SCRIPTS:
        pytest.fail(f"{name} is not a console script")
    p = parser(name, monkeypatch)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", REAL_PARSE)
    ns = p.parse_args(argv[1:])
    assert ns is not None


def test_the_example_check_sees_a_wrong_flag(monkeypatch):
    p = parser("occam-secret", monkeypatch)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", REAL_PARSE)
    with pytest.raises(SystemExit):
        p.parse_args(_argv("occam-secret split --held-out a --kept-out b --no-such-flag")[1:])


@pytest.mark.parametrize("name,argv", [
    ("occam-image", ["register", "out", "--cp", "https://cp.example.net", "--client-secret-file", "s",
                     "--key", "k", "--policies", "p"]),
    ("occam-credential", ["list", "--cp", "https://cp.example.net"]),
    ("occam-k8s", ["status", "--pool", "pool", "--client-secret-file", "s"]),
])
def test_client_id_is_required(name, argv, monkeypatch, capsys):
    p = parser(name, monkeypatch)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", REAL_PARSE)
    with pytest.raises(SystemExit):
        p.parse_args(argv)
    assert "--client-id" in capsys.readouterr().err
    assert p.parse_args(argv + ["--client-id", "occam-acme"]).client_id == "occam-acme"


def test_the_suite_never_reads_the_developers_variables():
    # tests/conftest.py removes them for every test: none depends on the shell it runs in.
    assert _cli.CP_ENV not in os.environ and _cli.CLIENT_ID_ENV not in os.environ


def test_no_console_script_defaults_to_the_operators_client():
    # A default is only ever the caller's own OCCAM_CLIENT_ID, never a client
    # written in the code.
    for path in (SDK / "occam").glob("*.py"):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r'"--client-id",[^\n]*default=([^,\n)]+)', text):
            assert m.group(1).strip() in ("default", "client_id", "env_default(CLIENT_ID_ENV"), (path.name, m.group(0))
        assert not re.search(r'"--client-id",[^\n]*default="', text), path.name
    assert _cli.CLIENT_ID_ENV == "OCCAM_CLIENT_ID"


def test_no_example_assumes_a_client():
    # An example run without --client-id stops on argparse's own message; none
    # falls back on a client, and none names the operator's.
    examples = sorted((SDK / "examples").glob("*.py"))
    assert examples
    asking = 0
    for path in examples:
        text = path.read_text(encoding="utf-8")
        assert "occam-automation" not in text, path.name
        for m in re.finditer(r'add_argument\("--client-id",([^\n]*)', text):
            asking += 1
            assert "required=True" in m.group(1) and "default=" not in m.group(1), f"{path.name}: {m.group(0)}"
    assert asking >= 9


@pytest.mark.parametrize("script", ["onboard_tenant.py", "resign_policies.py", "retire_policy.py",
                                    "set_policy_gpu.py", "withdraw_measurement.py"])
def test_an_example_without_client_id_says_so(script, tmp_path):
    done = subprocess.run([sys.executable, str(SDK / "examples" / script), "--cp", "https://cp.example.net",
                           "--client-secret-file", str(tmp_path / "s"), "--key", str(tmp_path / "k"),
                           "--policies", str(tmp_path / "p"), "--policy", "prod", "--measurement", "00" * 48],
                          capture_output=True, text=True, env={"PYTHONPATH": str(SDK), **_env()}, timeout=60,
                          check=False)
    assert done.returncode == 2, done.stderr
    assert "the following arguments are required" in done.stderr and "--client-id" in done.stderr


def test_the_okms_key_mode_says_it_is_experimental(monkeypatch):
    p = parser("occam-image", monkeypatch)
    build = dict(_cli.walk(p, "occam-image"))["occam-image build"]
    text = build.format_help()
    assert "EXPERIMENTAL" in text and "key mode okms (EXPERIMENTAL)" in text
    titles = [g.title for g in build._action_groups]
    assert "keys and secrets" in titles and "firmware (one of)" in titles


# ── occam-agent fetch ──────────────────────────────────────────────────────


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    out = b"!<arch>\n"
    for name, data in members:
        header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
        out += header + data + (b"\n" if len(data) % 2 else b"")
    return out


def _deb(binary: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("./usr/bin/occam-agent")
        info.size = len(binary)
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(binary))
    return _ar([("debian-binary", b"2.0\n"), ("control.tar.xz", lzma.compress(b"")),
                ("data.tar.xz", lzma.compress(buf.getvalue()))])


class _Package:
    def __init__(self, *, tamper_deb=False, other_key=False, unlisted=False):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pem = self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo)
        self.binary = b"\x7fELF fake agent"
        self.deb = _deb(self.binary)
        name = "occam-agent_1.4.2_amd64.deb"
        listed = "other.deb" if unlisted else name
        self.checksums = f"{hashlib.sha256(self.deb).hexdigest()}  {listed}\n".encode()
        signer = ec.generate_private_key(ec.SECP256R1()) if other_key else self.key
        self.sig = signer.sign(self.checksums, ec.ECDSA(hashes.SHA256()))
        served_deb = self.deb + b"x" if tamper_deb else self.deb
        self.files = {"/agent/latest": b"1.4.2\n", "/agent/signing-key.pem": self.pem,
                      "/agent/1.4.2/CHECKSUMS.txt": self.checksums, "/agent/1.4.2/CHECKSUMS.sig": self.sig,
                      f"/agent/1.4.2/{name}": served_deb}

    def __enter__(self):
        files = self.files

        class H(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = files.get(self.path)
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Length", str(len(body or b"")))
                self.end_headers()
                self.wfile.write(body or b"")

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        return self

    def __exit__(self, *a):
        self.server.shutdown()
        self.server.server_close()

    @property
    def fingerprint(self):
        return hashlib.sha256(self.pem).hexdigest()


def test_agent_fetch_writes_the_verified_binary(tmp_path, capsys):
    with _Package() as pkg:
        out, deb = tmp_path / "occam-agent", tmp_path / "a.deb"
        rc = agent_package.main(["fetch", "--cp", pkg.url, "--signing-key-sha256", pkg.fingerprint,
                                 "--out", str(out), "--deb-out", str(deb)])
        assert rc == 0, capsys.readouterr().err
        assert out.read_bytes() == pkg.binary and deb.read_bytes() == pkg.deb
        assert "occam-agent 1.4.2" in capsys.readouterr().out


@pytest.mark.parametrize("kw,match", [
    ({"tamper_deb": True}, "SHA-256"),
    ({"other_key": True}, "signature does not verify"),
    ({"unlisted": True}, "not listed exactly once"),
])
def test_agent_fetch_refuses_what_was_not_signed(kw, match):
    with _Package(**kw) as pkg, pytest.raises(VerificationError, match=match):
        agent_package.fetch(pkg.url, pkg.fingerprint)


def test_agent_fetch_refuses_a_signing_key_other_than_the_pinned_one(tmp_path, capsys):
    with _Package() as pkg:
        rc = agent_package.main(["fetch", "--cp", pkg.url, "--signing-key-sha256", "ab" * 32,
                                 "--out", str(tmp_path / "a")])
    assert rc == 1 and "not the one you pinned" in capsys.readouterr().err
    assert not (tmp_path / "a").exists()


def test_checksum_of_reads_one_line_only():
    h = "a" * 64
    assert agent_package.checksum_of(f"{h}  x.deb\n", "x.deb") == h
    assert agent_package.checksum_of(f"{h} *x.deb\n", "x.deb") == h
    assert agent_package.checksum_of(f"{h}  x.deb\n{h}  x.deb\n", "x.deb") is None
    assert agent_package.checksum_of(f"{'A' * 64}  x.deb\n", "x.deb") is None


# ── occam-secret, occam-keys ──────────────────────────────────────────────


def test_secret_split_then_combine(tmp_path, monkeypatch):
    src = tmp_path / "s"
    src.write_bytes(b"correct horse battery staple")
    held, kept, back = tmp_path / "h", tmp_path / "k", tmp_path / "b"
    assert secret_cli.main(["split", "--in", str(src), "--held-out", str(held), "--kept-out", str(kept)]) == 0
    assert held.read_text() != kept.read_text()
    assert secret_cli.main(["combine", "--held", str(held), "--kept", str(kept), "--out", str(back)]) == 0
    assert back.read_bytes() == src.read_bytes()
    assert secret_cli.main(["split", "--in", str(src), "--held-out", str(held), "--kept-out", str(tmp_path / "x")]) == 2


def test_keys_genkey_then_show(tmp_path, capsys):
    key, pw = tmp_path / "tenant.pem", tmp_path / "tenant.pass"
    assert keys_cli.main(["genkey", "--out", str(key), "--password-file", str(pw), "--new-password"]) == 0
    out = capsys.readouterr().out
    loaded = ts.load_key_file(key, password=pw.read_text().strip().encode())
    assert ts.signer_thumbprint(loaded) in out
    assert keys_cli.main(["show", str(key), "--password-file", str(pw)]) == 0
    assert ts.signer_thumbprint(loaded) in capsys.readouterr().out
    assert keys_cli.main(["genkey", "--out", str(key), "--password-file", str(pw)]) == 2


def test_keys_genkey_refuses_an_empty_password_file(tmp_path, capsys):
    pw = tmp_path / "p"
    pw.write_text("\n")
    assert keys_cli.main(["genkey", "--out", str(tmp_path / "k"), "--password-file", str(pw)]) == 1
    assert "empty" in capsys.readouterr().err


def test_the_console_scripts_main_modules_import():
    for target in SCRIPTS.values():
        assert callable(getattr(importlib.import_module(target.split(":")[0]), target.split(":")[1]))
    json.dumps(EXAMPLES)  # plain data


@pytest.mark.parametrize("content", [None, b"not a certificate\n"])
def test_occam_agent_a_bad_ca_cert_is_a_message_not_a_traceback(tmp_path, capsys, content):
    ca = tmp_path / "ca.pem"
    if content is not None:
        ca.write_bytes(content)
    code = agent_package.main(["fetch", "--cp", "https://cp.invalid", "--signing-key-sha256", "ab" * 32,
                               "--out", str(tmp_path / "agent"), "--ca-cert", str(ca)])
    assert code == 2
    err = capsys.readouterr().err
    assert f"--ca-cert {ca}: not a readable PEM CA certificate" in err, err
    assert "Traceback" not in err
