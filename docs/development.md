# Development

This guide is for contributors working on the `gef-mcp` repository. For
installation and use, start with the [README](../README.md).

## Requirements

Use Linux or WSL2, GDB built with Python 3.14, `uv`, and network access for the
initial GEF setup.

## Set up a checkout

From the repository root:

```bash
uv sync
uv run pytest -q
```

The test suite includes integration tests against a real GDB. To install the
package from the checkout with pip instead:

```bash
pip install .
```

This installs the server, its MCP SDK dependency, and the agent shim as an
importable module so `gef_session_open` can locate it from a checkout or
site-packages.

## Design documents

- [Project design](superpowers/specs/2026-12-25-gef-mcp-design.md)
- [Foundation plan](superpowers/plans/2026-12-25-gef-mcp-foundation.md)

## Releases

Create a release in the GitHub UI under **Releases → Draft a new release**.
Create a `v*` tag matching the `version` in `pyproject.toml`, add release
notes, and publish.

Publishing runs the `release` workflow. It builds the package, validates it
with `twine check`, verifies the tag matches the package version, uploads to
PyPI with Trusted Publishing, and attaches the same artifacts to the GitHub
release. PyPI rejects duplicate versions, so bump the version before publishing.
One-time Trusted Publisher registration is documented in
`.github/workflows/release.yml`.

## Agent host integrations

When an agent host launches the server itself, explicitly forward the
environment variables it needs: `GEF_MCP_CAPABILITIES`, `GEF_MCP_HOME`,
`GEF_MCP_ARTIFACTS`, and `GEF_MCP_AGENT`. Hosts do not automatically pass
through your shell environment, and the MCP SDK's own stdio client strips it
too. The shipped plugin manifests forward these variables, and `gef-mcp
install` embeds the agent label in generated configuration.
