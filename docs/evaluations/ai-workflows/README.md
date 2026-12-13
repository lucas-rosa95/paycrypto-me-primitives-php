# AI-Assisted Engineering Workflow Evaluations

> **Status:** Complete (Phase 6 Consolidated — 2026-12-12). Both evaluations (`evo-hq/evo v0.8.0` and `alibaba/open-code-review v1.14.11`) are finished, audited, and link-verified; awaiting human decision on PR/Issue consolidation and `/var/tmp/eval-ai-tools/` cleanup.
> **Authority:** Engineering workflow evaluation workspace only. **Not** a domain canonical, **not** an approved `PIPxxxxx`, and **not** authorization to modify CI, publish GitHub comments, merge, or adopt external tooling.

---

## 1. Purpose and Scope

This directory tracks two bounded engineering workflow evaluations executed in an isolated Primitives worktree (`work/issue-49-ai-workflow-eval`):

1. **Demand A — OpenCodeReview Evaluation ([Primitives Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49)):** Source-level security audit and empirical benchmark of [`alibaba/open-code-review`](https://github.com/alibaba/open-code-review) (`v1.14.11` @ `6bb0753a002fc6277ddb93be8980cba580362eab`) across **Delegation** (`ocr delegate preview/rule`) and **Native** (`ocr review`) modes as an optional, advisory, non-blocking reviewer.
2. **Demand B — `evo` Feasibility Study:** Controlled A/B comparative pilot (**Arm 1: Baseline without `evo`** vs **Arm 2: With `evo`**) of [`evo-hq/evo`](https://github.com/evo-hq/evo) (`v0.8.0` @ `ef9d8695b04a65e1aa958c94a987cbb0f2b6296f`) against open [`paycrypto-me/paycrypto-me-for-woocommerce#6`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6) at `main@5b7219dfb6304bec6ac1d9eb157025991235ce8d`.

---

## 2. Document Index and Live Phase Status

| Document | Responsibility | Current Status |
|---|---|---|
| [EXECUTION-PLAN.md](EXECUTION-PLAN.md) | Master 6-phase execution playbook, hard invariants, pinned environment, and human STOP gates (**Gate H1**, **Gate H2**). | All 6 phases complete |
| [issue-6-external-gate-spec.md](issue-6-external-gate-spec.md) | Specification, anti-gaming architecture, Host–Container `codex exec` bridge, `CODEX_HOME` isolation, and `5b7219d` baseline counter-proof for the immutable Issue #6 external gate. | Frozen (**Gate H1** approved; verified unchanged across all arms) |
| [evo-feasibility-study.md](evo-feasibility-study.md) | Final 10-section technical feasibility report for `evo-hq/evo` (`v0.8.0`), including Cohort A A/B (`Codex`), Cohort B (`Opus 5.5`) oracle false-negative audit, security audit, and final verdict. | **Final — Recommendation: `REJECT` (`v0.8.0`)** |
| [issue-49-open-code-review.md](issue-49-open-code-review.md) | Final evaluation report for OpenCodeReview (`v1.14.11`), including source security audit, rule-hijack counter-proof, and 3-way 5-case benchmark (Delegation vs Control vs Native). | **Final — Recommendation: `REJECT` CI & Delegation; optional local Native supplement only** |

---

## 3. Active Phase Tracker and Human Gates

| Phase | Description | LLM Spend | Gate / Prerequisite | Status |
|---|---|---|---|---|
| **Phase 1** | Living docs scaffold, immutable external Issue #6 gate (`gate.sh` + `benchmark.sh`), `5b7219d` counter-proof, and zero-cost `codex exec --help` bridge verification | `$0` | None | **Completed** |
| **Gate H1** | Human sign-off on external gate scripts + baseline proof, isolated `CODEX_HOME`, and per-arm hard caps (max 3 iterations/experiments, 15-minute wall-clock timeout) | `$0` | Phase 1 deliverables | **Approved (2026-12-10)** |
| **Phase 2** | Pilot B, Arm 1: Baseline (`codex-cli` without `evo`) — Stage A (Autonomous) + Stage B (Human-pilot guided) | Bounded | **Gate H1** approved | **Completed (2026-12-11)** (`gate.sh` PASS `490/490`, `benchmark.sh` `8.0/8.0`, `784.5s / 900s`) |
| **Phase 3 (Dual-Cohort)** | Pilot B — **Cohort A (`codex-cli`):** Arm A2 (`evo v0.8.0` @ `ef9d8695`: `exp_0000` `0.0` -> `exp_0001` `8.0` -> `exp_0002` `8.0`, `739s / 900s`, `493` PHPUnit tests); **Cohort B (`Claude Opus 5.5 · High`):** Arm B1 (Stage A complete: `gate.sh` PASS `518/518`, `benchmark.sh` `1.0/8.0` harness false-negative via `HMAC-SHA512` double-check) | Bounded | Phase 2 complete | **Cohort A Arm A2 Completed (2026-12-12)**; Cohort B Arm B1 Audited; **Phase 4 ready** |
| **Phase 4** | Pilot A, Part 1: OpenCodeReview `v1.14.11` Delegation mode + matched Control (same `Gemini 4 Neon · High`, no OCR rules) over `OCR-H1..H4` + `OCR-L1` | Bounded | Phase 3 complete | **Completed (2026-12-12)** (Delegation `4/4` `0` FP vs Control `10/10` `4` blocking `0` FP) |
| **Gate H2** | Human sign-off on Native `ocr review` LLM endpoint/model, transient `OCR_LLM_TOKEN` / isolated OAuth `ocr-home`, `--effort`, and `--max-tokens-budget` | `$0` | Phase 4 complete | **Approved (2026-12-12)** (`--effort medium`, `150K` initial -> `300K`/`450K` approved for `OCR-H2`/`L1`, OAuth revoked post-run) |
| **Phase 5** | Pilot A, Part 2: OpenCodeReview `v1.14.11` Native mode (`ocr review` + `gpt-6.3-astra`) head-to-head over the same 5 cases | Bounded | **Gate H2** approved | **Completed (2026-12-12)** (`5/5` complete, `8` findings, `0` FP, `16.7%–25%` GT recall, `980,772` tok, `6.1m`, OAuth revoked) |
| **Phase 6** | Final consolidation of all 10 `evo` sections and all Issue #49 questions, link verification, and environment cleanliness audit | `$0` | Phase 5 complete | **Completed (2026-12-12)** |

---

## 4. Non-Negotiable Operational Boundaries

- **Zero host installations:** All PHP, PHPUnit, `ocr`, and `evo` processes run inside ephemeral `podman run --rm` containers (`localhost/paycrypto-plugin-release-tools:0.4.3`, image ID `a2d2253a4c64`).
- **Protected trees untouched:** Primary checkouts of `paycrypto-me-primitives-php` (`work/issue-45-pip3-m05-c2` @ `a7ef662`), `paycrypto-me-for-woocommerce` (`main` @ `5b7219d`), host `~/.codex/`, and host `~/.evo/` are never mutated.
- **Documentation maintenance:** Every phase update maintains valid local and `blob/main` links verified by [`python3 scripts/check-doc-links.py`](../../../scripts/check-doc-links.py) without linking to ephemeral host runtime directories or ignored `skills/system/` artifacts.
