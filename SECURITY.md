# Security Policy

## Supported versions

This repository, `occam-sdk`, holds the Python SDK for oCCAM, published on
PyPI as the package `ovhcloud-occam` (`pip install ovhcloud-occam`). Only the
latest released version receives security fixes: a fix is released as a new
version, and earlier versions are not patched.

| Version | Supported |
|---|---|
| the latest release of `ovhcloud-occam` on PyPI | yes |
| earlier releases and tags | no |

## Reporting a vulnerability

Please do not report security vulnerabilities through public GitHub issues,
discussions or pull requests.

Report them privately through GitHub:
[Report a vulnerability](https://github.com/ovh/occam-sdk/security/advisories/new).

Please include:

- the affected command or module, and the version
  (`python -c "import occam; print(occam.__version__)"`)
- steps to reproduce
- the impact you observed or expect

## What to expect

- We acknowledge your report.
- We keep you informed of the progress towards a fix.
- Once a fix is released, we publish a GitHub security advisory and credit
  you, unless you prefer to stay anonymous.

## Scope

In scope: the code in this repository (the `occam` package, its command-line
tools, its examples and its tests) and its documentation.

Out of scope:

- vulnerabilities in OVHcloud products and services themselves, the oCCAM
  service included. Report these to the OVHcloud CSIRT
  (csirt@ovhcloud.com) or through the
  [OVHcloud bug bounty program](https://yeswehack.com/programs/ovh).
