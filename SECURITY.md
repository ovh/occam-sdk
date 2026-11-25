# Security policy

`occam-sdk` verifies attestation results and handles key material, so a
flaw in it can matter more than its size suggests. Thank you for reporting
one responsibly.

## Reporting a vulnerability

Do **not** open a public issue, pull request or discussion for a security
problem.

Report it privately through this repository's **Security** tab, *Report a
vulnerability* (a private security advisory). Include:

- the version of `occam-sdk` (`python -c "import occam; print(occam.__version__)"`);
- what an attacker can do, and under which assumptions;
- the steps or a minimal script that reproduce it;
- whether you believe it is already known or exploited.

We acknowledge a report within five working days, keep you informed while
we work on it, and agree a disclosure date with you. A fix is released as a
new version of `occam-sdk`; the advisory then credits you, unless you ask
otherwise.

## Scope

In scope: the code in this repository (the `occam` package, its
command-line tools and its examples), and a documented guarantee the SDK
does not hold (for example a result accepted that `verify` should refuse,
or a signature checked against the wrong key).

The attestation service itself is operated by OVHcloud and is not in this
repository; report a problem with the service the same way, and say so.

## Supported versions

Only the latest released version receives security fixes.
