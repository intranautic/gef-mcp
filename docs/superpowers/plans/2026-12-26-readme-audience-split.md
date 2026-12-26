# README Audience Split Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `README.md` a concise user guide and move repository-development guidance to `docs/development.md`.

**Architecture:** Documentation-only change. Keep user setup, client usage, safety, configuration, and runtime limitations in README; relocate contributor setup, tests, design/plan references, and release workflow to the development guide.

**Tech Stack:** Markdown; existing repository documentation.

**Spec:** `docs/superpowers/specs/2026-12-26-readme-audience-split-design.md`

## Global Constraints

- Preserve substantive guidance while moving it; do not silently drop or unnecessarily duplicate it.
- Keep user-facing setup/use, client registration, safety, configuration, and known limitations accessible from README.
- No code or runtime behavior changes.

## Review Focus

- User-facing commands and setup details are accidentally removed during the split — compare README against the current document and verify the quickstart remains actionable.
- Development instructions are left duplicated or inconsistent — verify the development guide has the contributor setup, test, design/plan, and release material, and README links to it.
- Relative links break after moving content — check all Markdown links in both documents.

---

### Task 1: Separate user and contributor documentation

**Files:**
- Modify: `README.md`
- Create: `docs/development.md`

**Interfaces:**
- Consumes: Current README content.
- Produces: A user-oriented root README and a contributor-oriented development guide, linked from README.

- [x] **Step 1: Create `docs/development.md`** with contributor checkout/setup requirements, local test commands, the existing design/plan references, and release procedure. Preserve the release workflow and version/tag requirements.
- [x] **Step 2: Rewrite `README.md`** with a short project description and clear user-oriented sections for quickstart, MCP client setup, common usage, safety, configuration, and known limitations. Add a clear link to `docs/development.md`; remove contributor-only material moved there.
- [x] **Step 3: Review content coverage and links.** Compare both files with the original README and confirm all guidance is retained in the appropriate audience document and every relative Markdown link resolves.
- [x] **Step 4: Run `git diff --check`.** Expected: no whitespace errors. No code test suite is needed for this documentation-only change.
