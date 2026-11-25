"""A fake ``ssh`` for ``occam-k8s node add`` and ``node remove`` (K8S-13a).

Run as ``[sys.executable, fake_ssh.py, ...]``. It refuses (exit 255, as ssh
does on a refused connection) a command line without ``-o BatchMode=yes``
before the destination, then records every call in the JSON file the
environment variable ``FAKE_SSH_STATE`` names::

    {"calls": [{"argv": [...], "stdin_b64": "...", "tag": "launch-000"}],
     "answers": {TAG: [{"rc": 0, "stdout": "..."}, ...]}}

The script's tag is read from its first line, ``## occam-k8s:<tag>``, which
``occam.k8s_host.Ssh`` writes. A tag with answers consumes them in order; a
tag without answers exits 0 with no output. With ``FAKE_SSH_BASH`` naming a
bash, the script is RUN by it instead (the launch script's own tests), with
the prelude ``id() { echo 0; }`` (a test runs as no root), then
``FAKE_SSH_PRELUDE`` when set (a test's own shadow of a command, ``stat`` or
``ip``), and stdin given.

Run as ``[sys.executable, fake_ssh.py, "-c", SCRIPT]`` it plays the ``bash``
of ``occam-k8s --host local``: no ssh option is accepted there, the
call is recorded under the host ``local``, and answered as above.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys


def main(argv: list[str]) -> int:
    path = os.environ["FAKE_SSH_STATE"]
    data = sys.stdin.buffer.read()
    with open(path, encoding="utf-8") as fh:
        state = json.load(fh)
    if argv[:1] == ["-c"]:
        # Run as the bash of ``--host local``: ``-c <script>``, no
        # ssh option, recorded under the host "local".
        if len(argv) != 2:
            print("fake bash: not -c <script>", file=sys.stderr)
            return 2
        host, script = "local", argv[1]
    else:
        # The options come before the destination: every one an -o pair.
        i, opts = 0, []
        while i < len(argv) and argv[i] == "-o":
            opts.append(argv[i + 1])
            i += 2
        if "BatchMode=yes" not in opts or i + 2 != len(argv):
            print("fake ssh: no BatchMode=yes before the destination, or not one command", file=sys.stderr)
            return 255
        host, command = argv[i], argv[i + 1]
        prefix = "bash -c "
        if not command.startswith(prefix):
            print("fake ssh: the command is not bash -c <script>", file=sys.stderr)
            return 255
        import shlex  # noqa: PLC0415

        script = shlex.split(command[len(prefix):])[0]
    first = script.splitlines()[0] if script else ""
    tag = first[len("## occam-k8s:"):] if first.startswith("## occam-k8s:") else ""
    state.setdefault("calls", []).append({"argv": argv, "host": host, "tag": tag, "script": script,
                                          "stdin_b64": base64.b64encode(data).decode()})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    bash = os.environ.get("FAKE_SSH_BASH")
    if bash:
        prelude = "id() { echo 0; }\n" + os.environ.get("FAKE_SSH_PRELUDE", "") + "\n"
        p = subprocess.run([bash, "-c", prelude + script], input=data, capture_output=True)
        sys.stdout.buffer.write(p.stdout + p.stderr)
        return p.returncode
    answers = state.get("answers", {}).get(tag) or []
    if not answers:
        return 0
    ans = answers.pop(0)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    sys.stdout.write(ans.get("stdout", ""))
    return int(ans.get("rc", 0))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
