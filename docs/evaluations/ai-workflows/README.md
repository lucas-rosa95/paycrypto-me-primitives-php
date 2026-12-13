# AI-Assisted Engineering Workflow Evaluations

> **Status:** Complete (2026-12-12) — final verdicts issued and published via [PR #51](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/51) ([Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49)); WooCommerce Issue #6 production follow-up opened in [`paycrypto-me-for-woocommerce#7`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/pull/7).
> **Authority:** Non-canonical pre-adoption evaluation record. **Not** a domain canonical, **not** a governed `PIPxxxxx`, and **not** authorization to alter CI, publish PR comments, merge, or install host tooling.

---

## 1. Final Verdicts & Document Ownership

| Track / Target | Evaluated Revision | Final Recommendation | Owning Record |
|---|---|---|---|
| **Demand A — OpenCodeReview** ([Primitives Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49)) | [`alibaba/open-code-review`](https://github.com/alibaba/open-code-review) `v1.14.11` @ `6bb0753a002fc6277ddb93be8980cba580362eab` | **REJECT** GitHub Actions CI & `ocr delegate`; **optional local supplement only** for Native `ocr review` static binary in an isolated container | [issue-49-open-code-review.md](issue-49-open-code-review.md) |
| **Demand B — `evo` Feasibility Study** ([WooCommerce Issue #6](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6) @ `5b7219d`) | [`evo-hq/evo`](https://github.com/evo-hq/evo) `v0.8.0` @ `ef9d8695b04a65e1aa958c94a987cbb0f2b6296f` | **REJECT** `v0.8.0` for stateful feature/bug-fix engineering workflows (re-evaluate only for scalar optimization if upstream adds external `:ro` gates, hard cost caps, and safe dispatch) | [evo-feasibility-study.md](evo-feasibility-study.md) |
| **External Issue #6 Oracle** | `paycrypto-me-for-woocommerce` `main` @ `5b7219dfb6304bec6ac1d9eb157025991235ce8d` | Frozen (`Gate H1` approved; SHA-256 verified unchanged across all arms and [PR #7](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/pull/7)) | [issue-6-external-gate-spec.md](issue-6-external-gate-spec.md) |
| **Execution Protocol & Sealed GT** | 6-phase playbook, hard invariants, `OCR-H1..H4` ground truth | All 6 phases complete; retained as reproducibility blueprint | [EXECUTION-PLAN.md](EXECUTION-PLAN.md) |

---

## 2. Completed Phase & Gate Log

| Phase / Gate | Scope | Outcome (Observed) |
|---|---|---|
| **Phase 1** | Living docs scaffold, immutable `:ro` Issue #6 gate (`gate.sh` + `benchmark.sh`), `5b7219d` counter-proof (`0.0/8.0`), `$0` `codex exec --help` bridge check | **Completed** (`$0` LLM) |
| **Gate H1** | Human approval of external gate scripts, isolated `CODEX_HOME`, and per-arm caps (`max 3` iterations/experiments, `900s` wall-clock) | **Approved (2026-12-10)** |
| **Phase 2** | Pilot B, Cohort A Arm A1 (Baseline `codex-cli` without `evo`) — Stage A + Stage B | **Completed (2026-12-11)**: `gate.sh` PASS (`490/490`), `benchmark.sh` `8.0/8.0`, `784.5s / 900s` |
| **Phase 3** | Pilot B — Cohort A Arm A2 (`codex-cli` + `evo v0.8.0`) & Cohort B Arm B1 (`Claude Opus 5.5 · High`) | **Completed (2026-12-12)**: Arm A2 `exp_0000` (`0.0`) -> `exp_0001` (`8.0`) -> `exp_0002` (`8.0`, `493` tests, `739s / 900s`); Arm B1 `gate.sh` PASS (`518/518`), `benchmark.sh` `1.0/8.0` (confirmed oracle false negative) |
| **Phase 4** | Pilot A, Part 1: OpenCodeReview `v1.14.11` Delegation vs matched Plain Peer-Review Control (`Gemini 4 Neon · High`) over `OCR-H1..H4` + `OCR-L1` | **Completed (2026-12-12)**: Delegation `4` (`0` blocking, `0` FP) vs Control `10` (`4` blocking, `0` FP) |
| **Gate H2** | Human approval of Native `ocr review` isolated OAuth (`ocr-home`), `--effort medium`, and `--max-tokens-budget` (`150K` -> `300K`/`450K`) | **Approved (2026-12-12)** (OAuth revoked and deleted post-run) |
| **Phase 5** | Pilot A, Part 2: OpenCodeReview `v1.14.11` Native (`ocr review` + `gpt-6.3-astra`) over the same 5 cases | **Completed (2026-12-12)**: `5/5` complete, `8` findings, `0` FP, `16.7%–25.0%` GT recall, `980,772` tok, `6.1m` |
| **Phase 6** | Consolidation of both final reports, doc-link verification, cleanliness audit, PR/Issue updates | **Completed (2026-12-12)** |

---

## 3. Enforced Operational Boundaries

- **Zero host installations:** All PHP, PHPUnit, `ocr`, and `evo` execution ran inside ephemeral `podman run --rm` containers (`localhost/paycrypto-plugin-release-tools:0.4.3`, image ID `a2d2253a4c64`).
- **Protected trees untouched:** Primary local checkouts (`paycrypto-me-primitives-php`, `paycrypto-me-for-woocommerce`), host `~/.codex/`, and absence of `~/.evo/` were verified unchanged before and after every phase.
- **Link and skill hygiene:** Verified via [`python3 scripts/check-doc-links.py`](../../../scripts/check-doc-links.py), with zero links to ephemeral host paths or ignored `skills/system/` artifacts.
