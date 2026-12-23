# Thirsty-Lang Defensive Verification

**Defensive configuration verification only. Not a penetration-testing tool.**
It consumes local JSON fixtures from standard input. There is no target argument,
network client, probing, payload execution, plugin loader, or remote mode.

`tl-defverify` compares a declared configuration with six least-privilege and
safe-default controls. Thirsty-Lang 0.9.25 evaluates the six controls in
`rules.thirsty`. Each report also runs a paired TARL enforcement check against
the real runtime: one policy allows a harmless output marker and the other
denies it. The denied run must terminate with an explicit refusal and no
output; an evaluation error or failed enforcement check cannot yield a pass.

## Run it

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
tl-defverify check < fixtures/safe.json
tl-defverify check < fixtures/unsafe.json
DFV_INSTALLED=1 python tests/verify.py
```

The CLI produces one JSON report. Exit codes: **0** all checks passed; **1**
valid configuration with findings; **2** invalid fixture or unverified result.
The format includes stable control IDs, remediation for each failed control,
the paired enforcement result, and hashes that identify the fixture and policy.
A report does not include the submitted JSON values or raw guest diagnostics.

## What the checks cover

Default deny, no wildcard grants, separate authority for writes, auditing that
fails closed, no sensitive diagnostics, and a bounded input limit. The shipped
fixtures make each control reproducible on a clean Linux installation. See
[the input and report contract](contracts/verification.md) for exact semantics.

The configuration checks verify **declarations**. They do not attest that an
external application implements those declarations. The enforcement probe
verifies refusal on the shipped Thirsty-Lang runtime path only. The legacy
offensive capabilities are outside this approved defensive replacement; their
disposition is tracked in the feature ledger.

MIT, licensed separately from the published Thirsty-Lang runtime dependency.
