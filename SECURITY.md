# Security policy

This repository ships `endpointctl`, a scan-only endpoint health and security
posture CLI. Please report vulnerabilities privately so they can be fixed
before they are public.

## Supported versions

Security updates are issued for the latest release on the default branch.
There is no long-term support window while the project is pre-1.0 (`0.1.x`).

## Reporting a vulnerability

**Do not open a public GitHub issue, discussion, or pull request** for a
suspected vulnerability.

Report privately with GitHub's private vulnerability reporting:

https://github.com/NovrusShehaj/endpoint-automation/security/advisories/new

If that form is not available, contact the maintainer through GitHub
([@NovrusShehaj](https://github.com/NovrusShehaj)) without including exploit
details or host output in a public issue.

Please include:

* A description of the issue and its impact
* The affected version or commit
* Steps to reproduce, or a proof of concept
* Any known workarounds

### What to expect

* Acknowledgement of a valid report, typically within 7 days
* A plan or a request for more information, typically within 14 days of
  acknowledgement
* Credit in the advisory unless you ask otherwise

Please do not disclose the issue publicly until a fix is released, or until
we agree a disclosure date.

## Scope

In scope:

* Unexpected host modification, or any apply path reachable without the
  documented remediation gate
* Command injection, shell interpretation, or OS-tool invocation outside
  `endpointctl/process.py`
* Leakage of sensitive OS-tool output (`raw_output`) into default reports or
  the audit log
* Privilege-check bypasses that change scan conclusions
* Supply-chain issues in released wheels or lockfile pins

Out of scope:

* Findings that require a malicious `endpointctl.toml` on a host the attacker
  already controls
* Raw OS-tool output that appears only with `--verbose` (that flag opts in)
* Issues that only reproduce on an unsupported Python version
