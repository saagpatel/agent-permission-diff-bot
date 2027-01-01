# Changelog

## Unreleased

- Moved the server-card report and contract schema addresses to `saagarpatel.dev`. New
  reports carry the new `$schema` value; reports saved with the old one still validate.
- Added a GitHub App (`agent-permission-diff app serve`) with two check runs and one
  updated PR comment: Agent Config Guard (permission widening explained with the vendored
  Range allow-rule engine) and Swallowed errors (new caught-and-dropped errors in Python and
  TypeScript, ranked by what they could hide). `app replay` proves the flow offline.
- Fixed permission identity, incomplete scan reporting, probe boundary truthfulness, URL and
  argument redaction, CLI validation, atomic report writes, and malformed server-card handling.
- Pinned the development toolchain and CI actions, added mypy and aggregate `make` checks, and
  expanded CI coverage through Python 3.14.
- Added `server-card-diff`, an offline MCP Registry metadata and server-card examiner with
  file, directory, and local Git-ref inputs.
- Added provenance-preserving normalization, explicit ABSENT/UNKNOWN and
  added/removed/widened/narrowed/changed semantics, deterministic gate policy, secret-safe
  rendering, and separate Registry, protocol-discovery, vendor-alias, and extension claims.
- Added versioned human, JSON, Markdown, and SARIF outputs, JSON Schema export/validation,
  pinned official standards documentation, fixtures, a CI recipe, and a five-minute demo.

## 0.5.0

- Added `agent-permission-diff simulate` for static/no-credential/no-network permission
  simulation across commands, GitHub Actions workflows, MCP config/MCPAudit evidence,
  Claude subagents, hook-policy snapshots, and built-in scenario fixtures.
- Added structured simulator outputs: full JSON, compact JSON summary, Markdown, risk
  facets, live-probe-needed gaps, schema discovery, JSON Schema export, and offline JSON
  validation.
- Added static scenario fixtures for approval laundering, OIDC deploy escalation, broad MCP
  tool/schema drift, Claude subagent inherited/bypass permissions, and hook-policy bypass
  gaps.
- Added explicit live-read-only GitHub Actions probe plumbing with live probes disabled by
  default.
- Added simulator output docs, docs-contract tests, a CI recipe, and repo-local agent
  context.

## 0.4.0

- Baseline release documented by existing README install and action examples.
