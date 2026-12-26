# README Audience Split

## Intent

Make the root README easy for `gef-mcp` users to scan, while keeping contributor
and agent-development guidance available in a separate document.

## Scope

- Refocus `README.md` on what the project does, installation and client setup,
  common usage, safety, configuration, and known limitations.
- Move repository-development setup, test commands, design/plan references, and
  release workflow to `docs/development.md`.
- Preserve technical details needed by users; this is an organization and
  readability change, not a feature or behavior change.

## Approaches

- Keep everything in README under separate audience headings: rejected because
  it preserves the current length and audience mixing.
- Add a root `CONTRIBUTING.md`: viable, but less consistent with the existing
  `docs/` structure.
- Use `docs/development.md` and make README user-oriented: selected because it
  gives contributor material a clear home without adding another root document.

## Constraints and calls

- Keep existing setup/use, client registration, safety, configuration, and
  known-limitation information accessible from README.
- Add a concise README link to the development guide.
- Avoid deleting or duplicating substantive guidance during the move.
- No code or runtime behavior changes.
