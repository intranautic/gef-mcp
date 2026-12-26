# Reliable, private diagnostics for gef-mcp

## Intent

Operators should know what `doctor` verified and what information a support
archive will disclose. Keep the single CLI and existing SDK. This change
does not alter debugger commands, access grants, or transports.

## Approaches

The user accepted the recommended order: reliability first, shared lifecycle
second, read-only reporting third. Starting with a dashboard would present
incomplete records as history. Starting with a broad refactor would delay
the diagnostic corrections. This design covers the first phase only.

## Diagnostic results

Keep text output and add `doctor --json` with a schema version, overall
result and checks containing label, status and a short reason. A failed
required check or an unverifiable required check exits nonzero. Optional
client configuration issues do not block unrelated checks.

- PASS: the stated check succeeded. A version command must exit successfully
  and produce recognizable version output.
- WARN: a known, nonblocking issue, such as an absent registration.
- FAIL: a required check failed.
- SKIP: intentionally omitted or not applicable.
- UNKNOWN: evidence could not be read or interpreted.

Parse each supported configuration using its actual structure. Verify the
named entry and its launch fields, distinguish disabled entries, and report
unsupported syntax as UNKNOWN. Do not print config contents. Report local
handshake results separately from client registration. Never edit a client
configuration during diagnosis.

## Local history

Persistent diagnostic history is opt-in. With it off, create no trace or
transcript link files and leave existing files untouched. Explain this
change in the upgrade notes. With it on, allow only timestamps, generated
correlation IDs, known tool and agent labels, duration, outcome and bounded
error categories. Exclude arguments, raw errors, paths, output and arbitrary
metadata. Keep files private to the operator. Report dropped events.

Proposed defaults: seven days and 50 MiB total for new-format history.
Prune only closed, recognized new-format traces, oldest first. If the budget
cannot be met safely, stop recording and report the condition. Never delete
legacy files automatically.

## Support exports

Use one selection and sanitization policy for preview and archive creation.
Default to sanitized diagnostic summaries. Require an explicit selection
for sanitized trace summaries. Omit legacy raw records, debugger logs,
transcript links, absolute source paths and arbitrary files. Preview lists
logical names, sizes and skip reasons without writing an archive. Refuse
oversized exports and preserve any previous archive on failure. Verify
member names, sizes and checksums before replacing the destination.

## Acceptance

Use temporary homes and synthetic data. Cover failed version probes, unrelated
name matches, disabled and malformed entries, JSON/text agreement, opt-out,
concurrent writes, retention limits, unavailable storage and interrupted export.
Seed arguments, errors and paths with synthetic secrets and verify absence in
new traces, diagnostics, previews, archive members and the manifest. Confirm
existing configuration and legacy history remain byte-identical.
