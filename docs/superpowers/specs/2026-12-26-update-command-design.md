# `gef-mcp update` command design

## Intent

Provide an operator-controlled way to update both the installed `gef-mcp`
package and its managed GEF checkout, while ensuring GEF always comes from the
`bata24/gef` fork. This is a local CLI command, not an MCP tool exposed to the
model.

## Goals and constraints

- `gef-mcp update` selects both MCP and managed GEF updates by default.
- `--mcp-only` and `--gef-only` select one component; they are mutually
  exclusive.
- Without `--yes`, print a preview of selected components and targets and make
  no changes. `--yes` authorizes the selected updates.
- The package updater uses the installed Python interpreter and its configured
  package index; it must not redirect to an unrelated package or Git remote.
- The managed GEF updater is hard-pinned to
  `https://github.com/bata24/gef`; do not accept arbitrary repository URLs.
- Preserve `gef.lock` semantics: record the new commit only after a successful
  refresh and keep a recoverable prior checkout until validation succeeds.
- Refuse GEF checkout replacement while owned sessions are active. Remote
  attachments do not use the managed checkout and do not block it.
- If an update fails, report which component failed and do not claim overall
  success. Do not silently roll forward or discard uncommitted managed-checkout
  changes.

## Non-goals

- Updating user-owned GEF installations or GDB configuration.
- Automatically updating in the background or from model tool calls.
- Changing MCP transports, debugger command permissions, or client
  registrations.
- Choosing arbitrary GEF forks or refs through CLI flags.

## Approaches

1. A single operator CLI command with independent component selectors and an
   explicit `--yes` gate. This is the chosen approach: it keeps update authority
   with the local operator while supporting partial recovery.
2. Separate commands for MCP and GEF updates. Rejected because both components
   would need duplicated preview/confirmation behavior.
3. An MCP tool callable by the model or an automatic startup update. Rejected
   because updating the running package/checkout has broad local side effects.

## Implementation calls

- Reuse the repository’s existing Python package invocation and `provision`
  module; add no third-party dependency.
- Fetch and validate the bata24/gef update in a staging checkout, then swap it
  into the managed location only after validation. Keep the previous checkout
  available for recovery until the swap and lock update complete.
- Preserve the managed virtual environment if compatible; if the upstream
  checkout’s requirements require rebuilding it, report the result rather than
  silently removing the existing one first.
- The CLI returns nonzero on any selected component failure and prints the
  resulting package version and GEF commit when available.
