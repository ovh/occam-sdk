#!/usr/bin/env python3
"""Ask a confidential inference VM a question through the local proxy.

    occam-ci-proxy --gateway https://<gateway> ... --listen 127.0.0.1:8088 &
    python examples/inference_client.py --proxy http://127.0.0.1:8088 \
        --api-key-file inference.key --model <model> "What is SEV-SNP?"

``occam-ci-proxy`` serves an OpenAI-compatible API on a loopback address: it
verifies the inference VM before it sends anything, then encrypts each
request end to end to a key born in that VM. Your client changes only its
base URL. This example speaks the API with the standard library
(``POST /v1/chat/completions``); with the ``openai`` package it is::

    from openai import OpenAI
    client = OpenAI(base_url="http://127.0.0.1:8088/v1", api_key=key)
    client.chat.completions.create(model=model, messages=[{"role": "user", "content": question}])

The API key is checked by the gateway inside the VM, never by the proxy, and
travels encrypted with the request. A refusal of the VM by the proxy is an
HTTP error naming why, before the question left your machine.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import urllib.error
import urllib.request


def ask(proxy: str, api_key: str, model: str, question: str, *, timeout: float = 120.0) -> str:
    """The model's answer, through the proxy at ``proxy`` (a loopback URL)."""
    body = json.dumps({"model": model, "messages": [{"role": "user", "content": question}]}).encode()
    req = urllib.request.Request(proxy.rstrip("/") + "/v1/chat/completions", data=body, method="POST",  # noqa: S310
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + api_key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            answer = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"the proxy answered {exc.code}: {exc.read().decode(errors='replace')}") from exc
    return answer["choices"][0]["message"]["content"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--proxy", default="http://127.0.0.1:8088", help="the proxy's address (default: %(default)s)")
    ap.add_argument("--api-key-file", required=True, help="your inference API key, first line")
    ap.add_argument("--model", required=True, help="the model the VM serves (GET /v1/models lists it)")
    ap.add_argument("question", help="what to ask")
    a = ap.parse_args(argv)
    key = pathlib.Path(a.api_key_file).read_text(encoding="utf-8").strip()
    print(ask(a.proxy, key, a.model, a.question))
    return 0


if __name__ == "__main__":
    sys.exit(main())
