# Contributing to occam-sdk

Thank you for your interest. Issues and pull requests are welcome.

This project follows OVHcloud's [Code of Conduct](CODE_OF_CONDUCT.md): by
taking part, you agree to respect it.

## How this repository works

This repository is **published from OVHcloud's internal repository**, where
the SDK is developed together with the attestation service it talks to.
Each release replaces the tree here with one signed commit and a tag
(`occam-sdk-vX.Y.Z`).

So a pull request is not merged here as it is:

1. it is reviewed here, in the open;
2. once accepted, the change is applied to the internal repository, with
   your authorship kept;
3. it reaches this repository with the next release, and the pull request
   is closed naming that release.

## Reporting a bug

Open an issue with the version (`python -c "import occam; print(occam.__version__)"`),
your Python version and operating system, what you ran and what you
expected. Never paste a token, a client secret, a private key or an
enrolment credential: the SDK never needs one in a bug report.

A **security** problem is never an issue: see [SECURITY.md](SECURITY.md).

## Proposing a change

- Keep a pull request to one change, with a test that fails without it.
- Run the tests before you open it:

  ```bash
  pip install -e '.[image]' pytest
  python -m pytest tests -q
  ```

- `cryptography` 50.0.1 or later is required: ML-KEM-768 (X-Wing, the
  secret wrap v2) and ML-KEM-1024 (MLKEM1024-P384, the confidential
  inference suite and the secret wrap v3).
- A change to what the SDK verifies (a rule of `occam.verify`, a binding, a
  signature format) must keep the existing test vectors unchanged: those
  vectors are shared with the service, and changing one is a change of
  contract. Say so in the pull request if you think one is wrong.

## Licence

By contributing, you agree that your contribution is licensed under the
Apache License 2.0, as the rest of this repository (`LICENSE`).
