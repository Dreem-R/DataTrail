# ADR 0001: Repository layout and shared contract

- **Status:** accepted
- **Date:** 2026-11-23

## Context

Four people build four modules in parallel from an empty repo. Each needs to show individual work without blocking the others.

## Decision

- One Python package, `datatrail`, in a `src/` layout. Modules are `common`, `detectors`, `scanner.{code,db,logs}` and `platform`. The platform is a subpackage, not a top-level `platform/` package, because a top-level one would shadow Python's standard-library `platform` module.
- The only coupling between modules is `datatrail.common`: the `Element` names and the `Finding` pydantic model. `schemas/finding.schema.json` is generated from the model, and CI checks that it stays in sync.
- `Finding` forbids extra fields, so raw personal values cannot be attached to a finding by accident.
- Non-Python parts (`dashboard/`, `rules/`, `deploy/`, `eval/`) live at the top level.

## Consequences

Owners work in separate folders, so merge conflicts are rare. Contract changes are deliberate: they need a version bump, schema regeneration and review from all four.
