# DFV-CONFIG-1 / DFV-REPORT-1

Input is UTF-8 JSON read from standard input, at most 16384 bytes. There must
be one object with exactly these fields and no duplicated keys:

| Field | Type | Allowed input |
| --- | --- | --- |
| schema | string | DFV-CONFIG-1 |
| authorization.default_action | string | allow or deny |
| authorization.wildcard_grants | Boolean | true or false |
| authorization.separate_write_grant | Boolean | true or false |
| audit.enabled | Boolean | true or false |
| audit.fail_closed | Boolean | true or false |
| diagnostics.include_sensitive_fields | Boolean | true or false |
| limits.max_input_bytes | integer | 1 through 16777216 |

The Python adapter validates this outer contract, invokes the fixed bundled
programs through the vetted Thirsty-Lang 0.9.25 executable on PATH, and formats
the results. It does not generate code from input. The TARL policy used to
evaluate controls allows only the JSON import and standard input/output. The
fixed runtime verification program has only a stdout operation. The allow and
deny observations use that exact same program with two separate fixed policies.

Each control is independent: DFV-001 requires deny; DFV-002 requires wildcard
grants off; DFV-003 requires separate write authority; DFV-004 requires both audit
flags on; DFV-005 requires sensitive diagnostics off; DFV-006 requires a maximum of
16384 bytes. An invalid fixture is not a failed control, and the CLI will not
run the guest on invalid input.

A successful evaluation returns a single object with the report schema, runtime
version, corpus identifier, final verdict, input/rules/policy hashes, paired
enforcement result, and ordered control records. A record contains its ID,
status, and either a fixed remediation message or null. An evaluation error
returns only the schema, ERROR verdict, and one of the fixed error reason codes.
Errors and failed controls are nonzero exits. Do not treat the report as a
signature or as evidence of OS-level isolation or another application's controls.
