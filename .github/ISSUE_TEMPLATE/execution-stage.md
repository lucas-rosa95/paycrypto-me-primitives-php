---
name: Execution Stage
about: Coordinate a milestone execution stage, bounded research spike, or contract checkpoint within approved boundaries.
title: "PIPxxxxx MXX/CX — <concise stage title>"
type: General
labels: []
---

<!-- For lightweight ordinary work that does not belong to a PIP milestone stage, open a blank Issue (treated as General ordinary work per PIP Specification v1.0 §3.1 when untyped, or select Issue Type General). -->

Parent coordination (if applicable): #<parent-issue> · Preceding stages: #<prev-issue> (merged in #<prev-pr>).

## Context / Motivation
<!-- State the concrete technical gap, unresolved invariant, design question, or milestone objective this stage addresses. -->

## Purpose
<!-- State the verifiable outcome this stage must establish within approved boundaries. -->

## Scope & Carry-Forwards
Owning record (if applicable): `<path/to/owning-doc.md>` (baseline `<SHA>`).

1. <!-- Concrete deliverable / open decision 1 -->
2. <!-- Concrete deliverable / open decision 2 -->

## Acceptance Criteria
- [ ] Joint decisions recorded in the owning document (with Execution Plan, milestone README, `docs/README.md`, root `README.md`, and parent Issue reconciled via the Documentation Maintenance Gate when applicable).
- [ ] Offline verification / probes pass on all configured runtimes with zero unexpected diagnostics (when code/probes apply).
- [ ] `python3 scripts/check-doc-links.py` and `bash scripts/check-release.sh` pass.
- [ ] Blind independent contract-first review completes with zero blocking findings.
