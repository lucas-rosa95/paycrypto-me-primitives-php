# Feasibility Study — `evo-hq/evo` (`v0.8.0`) Controlled A/B Pilot

> **Status:** Final (Phase 6 Consolidated — 2026-12-12). Cohort A (`Codex`: Arm A1 Baseline vs Arm A2 `evo v0.8.0`) complete; Cohort B (`Claude Opus 5.5 · High` Arm B1) audited; final recommendation issued below.
> **Authority:** Engineering workflow evaluation only — **not** a domain canonical, **not** an approved `PIPxxxxx`, and **not** authorization to install host packages, modify CI, or adopt `evo`.

---

## 1. Executive Summary & Recommendation

- **Recommendation (`adopt / expand pilot / defer / reject`):** **`REJECT` `evo-hq/evo` (`v0.8.0` @ `ef9d8695`) for PayCrypto.Me feature/bug-fix engineering workflows.**
  - *Re-evaluation trigger (deferred condition):* Revisit a future release **only** if PayCrypto.Me adopts a quantitative scalar-optimization problem (e.g., cryptographic/codec throughput benchmarking or fuzzing coverage) **and** upstream ships (1) read-only external gate enforcement, (2) native token/USD budget ceilings, and (3) safe non-`bypassPermissions` multi-agent dispatch.
- **Matched A/B Evidence (Cohort A — `codex-cli`, `gpt-6.2-astra / high`, Observed):**
  - **Arm A1 (Baseline without `evo`):** `gate.sh` **PASS** (`490/490` tests, `1,271` assertions), `benchmark.sh` **`8.0 / 8.0`**, `check-docs-drift.sh` **PASS**, `2` active iterations (`784.5s / 900s`).
  - **Arm A2 (With `evo v0.8.0`):** `exp_0000` (`0.0`) -> `exp_0001` (`8.0`, `500s`) -> `exp_0002` (`8.0`, `239s`, Stage B *confounded (non-causal)* per `D3`), `gate.sh` **PASS** (`493/493`, `1,286` assertions), `check-docs-drift.sh` **PASS**, total `739s / 900s`, dedicated Codex quota delta `-64%` 5h / `-10%` weekly.
  - **Delta attributable to `evo`:** **Zero incremental correctness or review-quality gain** on a multi-constraint stateful engineering task, paired with **five observed Podman/PHP operational friction points** (Section 7.4) and **three structural security/governance gaps** (Sections 7.1–7.3: zero in-worktree gate protection, `claude-code --permission-mode bypassPermissions` dispatch asymmetry, opt-out telemetry + detached Flask daemon + zero native token/cost cap).
- **Cross-Cohort Oracle Hazard & Capacity Evidence (Cohort B — `Claude Opus 5.5 · High`, Observed):**
  - Arm B1 achieved `gate.sh` **PASS** (`518/518` tests, `+44` new tests on the first try without running PHPUnit), yet our schema-agnostic external `benchmark.sh` scored **`1.0 / 8.0`** (false negative caused by Opus's independent `HMAC-SHA512` tweak check rejecting synthetic fault injection on a valid mainnet xpub). An autonomous `evo` loop would blindly `DISCARD` such a valid defense-in-depth patch.
  - Subscription quota percentages are recorded strictly per plan/bucket (dedicated Codex plan vs intermediate Antigravity third-party Claude bucket vs native Antigravity Gemini bucket) and are not conflated as cross-model pricing equivalents.

---

## 2. Pinned Environment, Versions & Artifact Integrity

All observations below are **observed** directly on the evaluation host and container runtime unless explicitly marked otherwise.

| Surface | Verified Value (Observed) |
|---|---|
| Host OS & CLI tools | Linux, `podman 6.2.1`, `git 2.56.1`, `python3 3.14.10`, `gh 2.106.1`, `codex-cli 0.175.0` (zero host `docker`, `php`, `composer`, `go`, `uv`, or `evo`) |
| Evaluation Primitives worktree | `work/issue-49-ai-workflow-eval` @ `a7ef662` |
| Protected Primitives checkout | `work/issue-45-pip3-m05-c2` @ `a7ef662` (untouched) |
| Target Pilot B repository & baseline commit | [`paycrypto-me/paycrypto-me-for-woocommerce`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce) `main` @ `5b7219dfb6304bec6ac1d9eb157025991235ce8d` (protected checkout untouched) |
| Ephemeral execution image | `localhost/paycrypto-plugin-release-tools:0.4.3` (`a2d2253a4c64`): PHP 8.3 (`gmp`, `gd`, `mysqli`, `pdo_sqlite`, `sqlite3`), Python 3.13.5, Git 2.47.3, Composer, WP-CLI, WordPress core `/usr/src/wordpress/` |
| Optional database image | `docker.io/library/mysql:8.0` (`6cd09145362d`) |
| `evo` source revision | [`evo-hq/evo`](https://github.com/evo-hq/evo) @ `ef9d8695b04a65e1aa958c94a987cbb0f2b6296f` (`evo-hq-cli 0.8.0`) |
| Containerized `evo` runtime method | Pre-built `:ro` `/var/tmp/eval-ai-tools/evo-pydeps` (`flask`, `portalocker`, `pyyaml`, `requests`) mounted via `PYTHONPATH=/evo/plugins/evo/src:/evo-pydeps python3 -m evo.cli` inside `podman run --rm --network=none` (zero host installation) |
| Excluded adjacent packages | GEPA, EvoSkill/SkillClaw, EverOS/MemSkill, and `verifiers` (strictly out of scope; not installed) |

---

## 3. Target Engineering Case & 8-Criterion Behavioral Gate

### 3.1 Pilot B Target: Open WooCommerce Issue #6

- **Issue:** [`paycrypto-me/paycrypto-me-for-woocommerce#6`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6) — *Bug: deterministic invalid BIP32 child can permanently stall xpub address allocation*.
- **Affected baseline files at `5b7219d`:**
  - `src/trunk/includes/processors/class-bitcoin-payment-processor.php`
  - `src/trunk/includes/services/pay-crypto-me-db-statements-service.php`
  - `src/trunk/includes/services/class-bitcoin-address-service.php`
- **Root defect summary:** `reserve_derivation_index_for_wallet()` selects `0` or `MAX(derivation_index) + 1` under an advisory wallet lock. On any `\Throwable` during `generate_address_from_xPub()` (including a deterministic BitWasp `InvalidDerivationException` at terminal path `0/{index}`), `BitcoinPaymentProcessor::resolve_derived_address()` deletes the reserved row via `release_derivation_index()` and rethrows, causing every subsequent order for that wallet to re-select the exact same permanently invalid index indefinitely.
- **Open architectural space:** Issue #6 deliberately leaves the durable persistence design open (for example, invalid-index marker rows vs allocation high-water mark / cursor, plus intermediate `0` vs terminal `index` differentiation, transient fault preservation, and `2_147_483_647` exhaustion handling).

### 3.2 Hard Gate and Graduated Scorer (`0.0 .. 8.0`)

Full architectural details, anti-gaming guarantees, and baseline counter-proof results are recorded in [issue-6-external-gate-spec.md](issue-6-external-gate-spec.md):

- **Hard Gate (`gate.sh`):** Mounted `:ro` outside agent worktrees. Enforces `php -l` across all changed/added/core PHP files, verifies the 44 pre-existing test files against `existing-tests.sha256` (failing immediately if any pre-existing test file is deleted or has test methods/assertions reduced, and flagging edits for inspection), and requires `./vendor/bin/phpunit -c phpunit.xml.dist --do-not-cache-result` to exit `0` with `>= 474` tests and `0` errors/failures.
- **Graduated Benchmark (`benchmark.sh`):** Mounted `:ro` outside agent worktrees. Always exits `0` when the harness executes and emits strict JSON (`{"score": <0.0..8.0>, "max_score": 8.0, "criteria": {...}}`), awarding `1.0` point per behavioral criterion (**C1** through **C8**) strictly via public PHP contracts and BitWasp `HierarchicalKeyFactory` / non-final `HierarchicalKey` constructor Dependency Injection (zero hardcoded new SQL column or table names).

---

## 4. Comparative Method & Anti-Contamination Protocol

1. **Dual-Cohort execution order (zero cross-contamination):**
   - **Cohort A (`codex-cli`: `gpt-6.2-astra / high`):** **Arm A1 (Baseline without `evo`)** -> **Arm A2 (With `evo`)** (queued for Codex weekly quota reset to preserve an unconfounded matched pair).
   - **Cohort B (`Antigravity ACP`: `Claude Opus 5.5 · High`):** **Arm B1 (Baseline without `evo`)** -> **Arm B2 (With `evo`)**, executed in fresh standalone clones rooted directly at `/var/tmp/eval-ai-tools/pilot-b-opus-{baseline,evo}` (zero access to `docs/evaluations/`, Cohort A clones, or `/var/tmp/eval-ai-tools/external-gate-issue6/`).
   - Every arm uses the exact verbatim Issue #6 problem statement in Stage A so persistence design remains genuinely open (`D2`).
2. **Workspace and credential isolation:**
   - Each arm starts from a fresh standalone clone of `paycrypto-me-for-woocommerce@5b7219dfb6304bec6ac1d9eb157025991235ce8d` (`origin` remote removed, `vendor/` populated from verified `wc-main-probe`, zero shared directory access between arms).
   - Each arm receives a dedicated isolated `CODEX_HOME` containing **only** a copy of `auth.json` and an identical minimal `config.toml` pinning `model` and `model_reasoning_effort`. Host `~/.codex/` and `~/.evo/` remain untouched and checksum-verified.
3. **Hidden external oracle:** Neither arm can read or mutate the external `:ro` gate directory. Between iterations, the orchestrator feeds only structured `gate.sh` / `benchmark.sh` outcomes, never the hidden benchmark harness source.
4. **Two-stage carryover control (`D3`):**
   - **Stage A (Autonomous — zero human hints):** Runs strictly within the **Gate H1**-approved iteration and wall-clock budget. Records elapsed time, iteration count, `gate.sh` status, `benchmark.sh` score trajectory (`0.0..8.0`), token/usage telemetry (observed where emitted, otherwise labeled unavailable), and full `git diff`.
   - **Stage B (Human-pilot guided):** The project owner reviews the Stage A patch/architecture and provides bounded steering within the approved cap. Any Arm 2 Stage B acceleration attributable to human pilot familiarity from Arm 1 is explicitly tagged **confounded (non-causal)** in Section 8.

---

## 5. Execution Log, Commands & Observed Failures

- **Phase 1 baseline verification (Observed, `$0` LLM spend):**
  - Immutable external gate built and counter-proved against clean `paycrypto-me-for-woocommerce@5b7219d` (see [issue-6-external-gate-spec.md](issue-6-external-gate-spec.md)).
  - `codex-cli 0.175.0` non-interactive flags verified via `codex exec --help` (`-C`/`--cd`, `-s`/`--sandbox`, `--json`, `-m`/`--model`, `--ephemeral`, `--skip-git-repo-check`).

- **Phase 2 — Arm 1: Baseline without `evo` (Observed):**
  - **Stage A (Iteration 1 — Autonomous, zero human hints):**
    - Executed `codex exec` in the isolated baseline clone (`gpt-6.2-astra`, `model_reasoning_effort = "high"`, `sandbox_mode = "workspace-write"`, `approval_policy = "never"`).
    - Iteration 1 reached the behavioral implementation and tests (`gate.sh` **PASS** at `484/484` tests; `benchmark.sh` **`8.0 / 8.0`** across `C1..C8` verified in `iter1-benchmark-rescore.json`), then terminated on timeout at **`420.3s`** while checking documentation drift prior to human review cleanup, explicit schema evolution, and canonical doc updates.
  - **Stage B (Iteration 2 — Human code review pass, 2026-12-11):**
    - **Pre-check (`2026-12-11T17:38:34Z`):** Verified pinned SHA-256 digests of all 4 external gate artifacts (`gate.sh`, `benchmark.sh`, `benchmark-runner.php`, `existing-tests.sha256`), isolated `config.toml`, and clean protected checkouts.
    - **Quota window wait (`17:39:08Z .. 17:39:11Z`):** Initial `codex exec` invocation exited `1` in `3.714s` with a usage-limit window message (*"try again at 2:43 PM"* `-03`) before making any workspace edits; retried cleanly after the reset window.
    - **Iteration 2 (`17:43:52Z .. 17:49:56Z`):** Ran `timeout 450 codex exec --cd <baseline-clone> --sandbox workspace-write --json -o <last-message> --ephemeral -` with verbatim human code-review feedback (no gate/benchmark/score leakage):
      1. Evolved `paycrypto_me_bitcoin_derivation_indexes` to `DbInstaller::DB_VERSION = '3'` with explicit `status VARCHAR(32) NOT NULL DEFAULT 'allocated'` (`STATUS_ALLOCATED`, `STATUS_INVALID_TERMINAL`), `mark_derivation_index_invalid()`, `!DbInstaller::is_current()` pre-upgrade runtime fallback, and no fabricated `v3.sql`.
      2. Extracted `InvalidTerminalChildException` into `src/trunk/exceptions/InvalidTerminalChildException.php` extending `PayCryptoMeException` (preserving BitWasp `InvalidDerivationException` as `$previous`).
      3. Replaced hardcoded retry threshold with `BitcoinPaymentProcessor::MAX_TERMINAL_DERIVATION_ATTEMPTS = 5` (bounded below BIP-44 gap limit `20`) and added recovery/exhaustion tests.
      4. Updated canonical `docs/GUIDE-PLUGIN-ARCHITECTURE.md` and `docs/GUIDE-DB-SCHEMA-UPGRADE.md` (keeping `AGENTS.md` at `4,360 / 16,384` bytes).
      - Finished cleanly with `exit_code = 0` in **`364.169s`** (`turn.completed` usage: `2,245,702` input tokens including `2,148,608` cached, `13,073` output tokens including `1,621` reasoning).
    - **Post-turn verification (Container + Host):**
      - `composer dump-autoload` inside `localhost/paycrypto-plugin-release-tools:0.4.3` registered `InvalidTerminalChildException.php`.
      - External `:ro` `gate.sh`: **PASS** (`exit 0`, `94` PHP files linted with `0` errors; `5` modified pre-existing unit test files flagged and diff-inspected with `0` deleted and `0` weakened assertions; PHPUnit `490` tests, `1,271` assertions, `4` skipped, `0` errors, `0` failures in `9.934s`).
      - External `:ro` `benchmark.sh`: **`8.0 / 8.0`** (`exit 0`, `C1..C8` all `1.0` / `passed: true`).
      - `./scripts/check-docs-drift.sh`: **PASS** (`exit 0`, `13` documents audited, `AGENTS.md` `4,360 / 16,384` bytes).
      - Post-check (`2026-12-11T17:51:18Z`) confirmed external gate SHA-256 digests, host `~/.codex/` SHA-256 digests, `~/.evo` absence, and protected checkouts completely unchanged.
    - **Observed pre-release gap:** Live MySQL `tests/bin/dump-schema.php` (`src/trunk/tests/schema/v3.sql`) and `./scripts/schema-tests.sh` could not run inside the Arm 1 sandbox (no Docker Compose daemon inside Codex workspace) and remain explicitly documented as a pre-release step.

- **Cohort B (Antigravity ACP — `Claude Opus 5.5 · High` / `Auto`, third-party bucket on intermediate Antigravity plan):**
  - **Arm B1 (Baseline without `evo` — Stage A Autonomous, zero human hints, 2026-12-11/12):**
    - Received the exact byte-identical verbatim Issue #6 prompt in an isolated standalone clone (`/var/tmp/eval-ai-tools/pilot-b-opus-baseline`, `5b7219d`, zero visibility into Cohort A or `docs/evaluations/`).
    - **Execution & plan-capacity observation:** Session 1 exhausted the third-party 5-hour window (`100% -> 0%`, weekly `97% -> 47%`) during read/investigation before writing any file. Session 2 resumed neutrally from the same thread, implemented the full fix + 44 new unit tests without running PHPUnit once, and hit the third-party weekly cap (`47% -> 0%`, reset `119h50m`) immediately prior to editing `docs/GUIDE-PLUGIN-ARCHITECTURE.md` (already cross-referenced in its new processor docblock).
    - **Independent `:ro` verification (`$0` LLM):**
      - `composer dump-autoload` + `gate.sh`: **PASS (`exit 0`)** — `97` PHP files linted (`0` syntax errors), `1` pre-existing test file updated (`7/15 -> 7/15`, `0` weakened), **518 PHPUnit tests, 1,427 assertions (`+44` new tests), 4 skipped, `0` errors, `0` failures (`10.438s`)** on the first try.
      - `./scripts/check-docs-drift.sh`: **PASS (`exit 0`)** (`13` docs, `AGENTS.md` `4,360 / 16,384` B).
      - `benchmark.sh`: **`1.0 / 8.0`** (`C1` PASS, `C2..C8` FAIL) — **confirmed harness false negative** (see Section 7.4 & Section 8.6): Opus 5.5 added independent BIP32 `HMAC-SHA512` tweak verification (`BitcoinAddressService::invalid_tweak_reason()` + `classify_bip32_tweak()`) checking `IL == 0` or `IL >= SECP256K1_ORDER` before accepting `InvalidDerivationException` as a permanent skip. Because `benchmark-runner.php` injects a synthetic `InvalidDerivationException` on a mathematically valid mainnet xpub (`0 < IL < n`), Opus intentionally refused to mark it permanently invalid (`C2..C7` = `0.0`). `C8` failed only on `migrationDoc=no` because the weekly cap stopped execution right before the canonical doc update.
      - Artifacts archived in `/var/tmp/eval-ai-tools/phase2b-handoff/` (`arm-b1-stage-a.diff`, `telemetry-arm-b1.json`) and `/var/tmp/eval-ai-tools/pilot-b-opus-baseline-logs/`.
  - **Arm B2 (With `evo`):** Deferred/optional pending third-party bucket reset; Cohort A remains the primary matched A/B pair.
- **Cohort A — Arm A2 (Codex `gpt-6.2-astra / high` + `evo v0.8.0`, Observed, 2026-12-12):**
  - **Baseline (`exp_0000` @ `5b7219d`):** `COMMITTED`, `score = 0.0 / 8.0` (`474` PHPUnit tests, `0s` Codex).
  - **Stage A (`exp_0001` — Autonomous, zero human hints, `timeout 500`):**
    - `codex exec` reached `exit_code = 124` at **`500s`** (`77` JSONL events; `turn.completed` not emitted, token usage unavailable).
    - `./scripts/check-docs-drift.sh` **PASS** (`exit 0`). `evo run exp_0001`: **`COMMITTED`**, `score = 8.0 / 8.0` (`C1..C8` all `1.0`, `490` PHPUnit tests, `11` files changed `+508/-59`), `rank: 1` on `evo frontier`.
    - **Observed isolated Codex quota delta (dedicated Codex plan):** 5h `86% -> 43%` (`-43%`), weekly `82% -> 75%` (`-7%`).
  - **Stage B (`exp_0002` — Human code review pass, `timeout 390`, tagged *confounded (non-causal)* per `D3`):**
    - Pre-check (`2026-12-12T19:34:35Z`) verified unchanged external gate SHA-256 digests, isolated `codex-home-evo`, and clean protected checkouts. `evo new --parent exp_0001` created `exp_0002` worktree; `vendor/` copied from `pilot-b-evo`.
    - `codex exec` finished cleanly with `exit_code = 0` in **`239s`** (`107` JSONL events; `turn.completed` usage: `1,134,896` input tokens including `1,074,944` cached and `59,952` uncached, `8,674` output tokens including `1,297` reasoning).
    - `./scripts/check-docs-drift.sh`: **PASS** (`exit 0`, `13` docs, `AGENTS.md` `4,360 / 16,384` bytes).
    - `evo run exp_0002` attempt 1 scored `1.0` (`score_regressed`, `phpunitRc=2`) because `InvalidTerminalChildException` had been moved to `src/trunk/exceptions/InvalidTerminalChildException.php` and `composer dump-autoload` had not yet run in the PHP container.
    - After running `composer dump-autoload` inside `localhost/paycrypto-plugin-release-tools:0.4.3`, PHPUnit passed **`493` tests, `1,286` assertions, `4` skipped, `0` errors/failures (`9.521s`)**, and `evo run exp_0002` attempt 2 recorded **`COMMITTED exp_0002 8.0`** (`C1..C8` all `1.0`), `rank: 1` on `evo frontier`.
    - Total diff `5b7219d..evo/run_0000/exp_0002`: `17` files (`16` repository files + `.evo/project.md`), `634+ / 70-`.
    - **Observed isolated Codex quota delta (dedicated Codex plan):** Stage B `exp_0002` (`239s`): 5h `43% -> 22%` (`-21%`), weekly `75% -> 72%` (`-3%`). **Arm A2 total (`exp_0001 + exp_0002`, `739s`):** 5h `86% -> 22%` (`-64%`), weekly `82% -> 72%` (`-10%`).
    - Post-check (`2026-12-12T19:41:58Z`) confirmed external gate SHA-256 digests, host `~/.codex/` SHA-256 digests, `~/.evo` absence, and protected checkouts unchanged. Artifacts archived in `/var/tmp/eval-ai-tools/phase3-handoff/`.

---

## 6. Quantitative & Qualitative Comparison (Including Real Costs)

All metrics below are **observed** from execution artifacts unless explicitly marked **unavailable** or **pending**.

| Metric | Arm 1: Baseline (Stage A / Stage B) | Arm 2: With `evo` (Stage A / Stage B) | Provenance Label |
|---|---|---|---|
| Hard Gate (`gate.sh`) pass/fail | Stage A: **PASS** (`484/484`) / Stage B: **PASS** (`490/490`, `1,271` assertions, `0` failures) | Stage A (`exp_0001`): **PASS** (`490` tests) / Stage B (`exp_0002`): **PASS** (`493` tests, `1,286` assertions, `4` skipped, `0` failures after `composer dump-autoload`) | Observed |
| Graduated score (`0.0 .. 8.0`) | Stage A: **`8.0 / 8.0`** / Stage B: **`8.0 / 8.0`** (`C1..C8` all `1.0`) | Baseline `exp_0000`: **`0.0`** -> Stage A `exp_0001`: **`8.0 / 8.0`** -> Stage B `exp_0002`: **`8.0 / 8.0`** (`C1..C8` all `1.0`; attempt 1 `1.0` pre-autoload) | Observed |
| Canonical docs drift (`check-docs-drift.sh`) | Stage A: *Timed out during check* / Stage B: **PASS** (`exit 0`, `13` docs, `AGENTS.md` `4,360 B`) | Stage A (`exp_0001`): **PASS** (`exit 0`) / Stage B (`exp_0002`): **PASS** (`exit 0`, `13` docs, `AGENTS.md` `4,360 B`) | Observed |
| Iterations / `evo` experiments (`COMMITTED` / `DISCARDED`) | **2 active iterations** (`1` Stage A + `1` Stage B; plus `1` `3.7s` quota-wait retry with zero edits) | **3 `evo` experiments** (`exp_0000`, `exp_0001`, `exp_0002` — all `COMMITTED`, `0` `DISCARDED`; `exp_0002` required 2 `evo run` attempts due to `composer dump-autoload`) | Observed |
| Wall-clock duration (seconds) | Stage A: **`420.3s`** (timeout) / Stage B: **`364.169s`** (exit `0`) — Total: **`784.469s / 900s`** | Stage A (`exp_0001`): **`500s`** (timeout, `exit 124`) / Stage B (`exp_0002`): **`239s`** (`exit 0`) — Total: **`739s / 900s`** | Observed |
| Token consumption & USD cost | Stage A: **Unavailable** (earlier session event log not preserved) / Stage B: **`2,245,702` input** (`2,148,608` cached, `97,094` uncached) + **`13,073` output** (`1,621` reasoning); USD cost **unavailable** (subscription auth) | Stage A: **Unavailable** (timeout before `turn.completed`) / Stage B: **`1,134,896` input** (`1,074,944` cached, `59,952` uncached) + **`8,674` output** (`1,297` reasoning); dedicated Codex quota delta: Stage A 5h `-43%` / weekly `-7%`, Stage B 5h `-21%` (`43% -> 22%`) / weekly `-3%` (`75% -> 72%`), Arm A2 total 5h `-64%` / weekly `-10%`; USD cost **unavailable** (subscription auth) | Observed (Stage B tokens, Stage A/B Codex quota deltas) / Unavailable (Stage A tokens, USD) |
| Human pilot steering friction & review quality | Stage A solved behavioral mechanics (`8.0/8.0`) without `DB_VERSION = '3'` or separate exception file; Stage B resolved all 4 human-review structural/doc items cleanly in 1 turn (`12` modified files + `2` new files, `528+/56-`) | Stage A solved behavioral mechanics + docs (`8.0/8.0`, `11` files `+508/-59`) under `500s` cap; Stage B (**confounded (non-causal)** per `D3`) completed `DB_VERSION = '3'`, `InvalidTerminalChildException.php`, `MAX_TERMINAL_DERIVATION_ATTEMPTS = 5`, and docs in `239s` (`16` repo files + `.evo/project.md`, `634+/70-`) | Observed |

---

## 7. Security, Isolation, Permissions & Gate Integrity Audit

Source-level inspection of `evo@ef9d8695b04a65e1aa958c94a987cbb0f2b6296f` (`v0.8.0`) and pre-pilot container counter-proofs established three material findings that govern Phase 3 execution:

### 7.1 Zero Worktree Gate Protection (Observed & Empirically Counter-Proved)

- **Source evidence:** `evo run` executes `--gate` and `--benchmark` commands interpolated with `{worktree}` via `sh -c`. In `plugins/evo/agents/verifier.md:56`, `evo` explicitly notes that its `post` verifier audit is advisory because `evo run` auto-commits passing experiments before post-audit review.
- **Empirical Podman counter-proof:** In a pre-Phase-1 isolated container probe where `app.php` remained broken while the candidate modified an in-worktree `test_gate.php` to return success, `evo run` recorded `COMMITTED exp_0001 1.0`.
- **Mandatory mitigation:** In-worktree tests cannot serve as `evo`'s acceptance oracle. Both `gate.sh` and `benchmark.sh` are stored outside the agent worktree and mounted `:ro` into ephemeral evaluation containers, with `existing-tests.sha256` guarding pre-existing PHPUnit tests.

### 7.2 Opt-Out Telemetry, Version-Check Egress & Background Dashboard Daemon (Observed)

- **Source evidence:**
  - `plugins/evo/src/evo/telemetry.py:31-32,103-111` sends opt-out usage telemetry to `telemetry.evo-hq.com`.
  - `plugins/evo/src/evo/version_check.py:24,98-118` queries PyPI every 24 hours unless disabled.
  - `plugins/evo/src/evo/cli.py:409-416` spawns a detached background supervisor hosting a Flask dashboard on `127.0.0.1:8080` during `evo init`.
- **Mandatory mitigation:** Every `evo` invocation sets `EVO_TELEMETRY=0`, `DO_NOT_TRACK=1`, and `EVO_SKIP_VERSION_CHECK=1`, and executes inside `podman run --rm` so the detached Flask supervisor is automatically reaped when the container exits.

### 7.3 Host/Orchestrator Asymmetry, Hook Execution & Lack of Native Cost Caps (Observed)

- **Source evidence:**
  - `plugins/evo/src/evo/dispatch.py:372,571` supports `evo dispatch` **only** for `claude-code`, invoking it with `--permission-mode bypassPermissions` (`hosts/claude_fork.py:241`).
  - For Codex (`host_install/codex.py:116`), `evo` relies on prose skill loops (`skills/optimize/SKILL.md:106`, where `budget` and `stall` are prompt-level instructions rather than hard engine limits) and installs base64-encoded `node -e eval(...)` hooks (`host_install/codex.py:62,220,445`).
  - `plugins/evo/src/evo/core.py` enforces only finite scalar `score` parsing (`_finite_score`), `max_attempts`, and `--per-exp-timeout`; it has **no** built-in token or USD budget ceiling.
- **Mandatory mitigation:** Pass `--no-trust-hooks`, never mutate host `~/.codex/`, enforce hard iteration (`max 3`) and wall-clock (`15 min`) caps in the outer Host–Container orchestrator loop, and pass `--per-exp-timeout` explicitly at `evo init`.

### 7.4 Observed `evo` Operational Friction in Podman (Arm A2)

- **Python dependencies (`evo-pydeps`):** `localhost/paycrypto-plugin-release-tools:0.4.3` lacked `evo` Python dependencies, requiring a pre-built `:ro` `evo-pydeps` directory injected via `PYTHONPATH`.
- **Same-path bind-mount & `safe.directory`:** Running `evo` inside Podman while running `codex exec` on the host required identical host/container bind-mount paths (`-v /var/tmp/eval-ai-tools/pilot-b-evo:/var/tmp/eval-ai-tools/pilot-b-evo -w ...`) and `GIT_CONFIG safe.directory='*'` so git worktree pointers resolved on both sides.
- **Gitignored `vendor/`, Composer classmap & `benchmark`-before-post-`gate` order:** `evo new` creates clean git worktrees without gitignored `src/trunk/vendor/`, requiring explicit `cp -a` of `vendor/` per worktree. Moreover, `evo run` executes `--benchmark` *before* post-gates (`--gate`), so placing `composer dump-autoload` only in `--gate` caused `exp_0002` attempt 1 to fail with `1.0 / 8.0` (`phpunitRc=2`) after `InvalidTerminalChildException` moved to `src/trunk/exceptions/InvalidTerminalChildException.php`; running `composer dump-autoload` before `evo run` resolved attempt 2 cleanly (`8.0 / 8.0`).
- **Benchmark command contract & background daemon:** `evo run` requires `{worktree}` and `> "$EVO_RESULT_PATH"` in the configured benchmark command, and `evo init` spawns a background Flask dashboard process (reaped when `podman run --rm` exits).

---

## 8. Methodological Limitations, Carryover Bias & Operational Risks

*Preliminary methodological boundaries recorded prior to Pilot B execution, plus Arm 1 observations (to be finalized after Phase 3):*

1. **Sample size (`N = 1` open issue):** Pilot B evaluates one multi-constraint stateful defect (`paycrypto-me-for-woocommerce#6`). Results measure operational mechanics, gate integrity, and steering friction on this class of problem rather than universal statistical superiority across tasks.
2. **Single human pilot carryover:** Because the same project owner reviews Arm 1 Stage B before Arm 2 Stage B, Stage A (zero human hints) serves as the unconfounded primary autonomous baseline, and any Arm 2 Stage B speedup informed by Arm 1 design insight will be tagged **confounded (non-causal)**.
3. **Codex prose-loop vs `claude-code` `evo dispatch`:** Because `evo v0.8.0` restricts automated `evo dispatch` to `claude-code` (`--permission-mode bypassPermissions`), Arm 2 evaluates `evo`'s actual Codex-compatible CLI/worktree/frontier surface (`evo init`, `evo new`, `evo run`, `evo frontier`) under controlled orchestration rather than granting unrestricted host permissions.
4. **Stage A token telemetry gap & observed Codex quota burn (Cohort A, Arm A1):**
   - Stage A timed out at `420.3s` without a preserved event JSONL log for token accounting.
   - Stage B encountered a `3.714s` quota-window pause (`2026-12-11T17:39:08Z`) before resuming cleanly at `17:43:52Z`.
   - **Observed 5-hour quota consumption (isolated):** The single Stage B iteration (`364.169s`, `2,245,702` input / `13,073` output on `gpt-6.2-astra / high`) consumed **`~37%` of the 5-hour quota window** (`63%` remaining, resetting in `4h 43m`).
   - **Observed weekly quota limit (`0%` remaining, resetting in `4d 4h`):** Reached cumulatively across other unrelated parallel Codex sessions during the same week (not caused solely by the two Issue #6 iterations). Nonetheless, `~37%` of a 5-hour window per single high-effort turn demonstrates that multi-experiment `evo` loops (`3+` experiments) on subscription-tier frontier `high` settings face severe quota saturation risk.
5. **Dual-Cohort isolation, subscription-bucket fairness & human-pilot carryover (Cohort B — `Claude Opus 5.5 · High`):**
   - Cohort B **Stage A** ran in a fresh standalone clone (`/var/tmp/eval-ai-tools/pilot-b-opus-baseline`) with zero visibility into Cohort A or `docs/evaluations/`, keeping Stage A **unconfounded** and directly comparable to Cohort A Stage A on engineering behavior.
   - **Subscription/plan fairness boundary:** Quota percentages are strictly **non-comparable as cross-model pricing equivalents** because Cohort A ran on a **dedicated Codex subscription plan**, whereas Cohort B ran on a **third-party Claude bucket bundled inside an intermediate Antigravity plan** (separate from Antigravity's native Gemini bucket). All quota percentages are recorded solely as factual operational capacity observations for the project owner's actual current plans.
6. **Automated oracle false-negative hazard (Observed on Cohort B Arm B1):** Even a schema-agnostic black-box behavioral scorer (`benchmark-runner.php`) produced a severe false negative (**`1.0 / 8.0`** despite `518/518` passing tests and two typed domain exceptions) when a candidate (`Claude Opus 5.5`) implemented stricter cryptographic cross-verification (`HMAC-SHA512` check of `IL == 0` / `IL >= n`) that rejected the harness's synthetic fault injection on a valid mainnet xpub. Under an autonomous `evo` loop, this would cause `evo` to `DISCARD` a valid defense-in-depth design — demonstrating empirically that graduated benchmarks cannot substitute for senior engineering review.
7. **Arm A2 timeout variance & Stage B confounding (`D3`):** Arm A2 Stage A used a `500s` timeout (vs `420.3s` in Arm A1 Stage A), allowing `exp_0001` to complete more doc updates before timing out; Arm A2 Stage B (`exp_0002`, `239s`) is explicitly tagged **confounded (non-causal)** per `D3` because the human reviewer already knew the Arm A1 Stage B review structure.

---

## 9. Reproduction, Cleanup & Reversibility

- **Zero repository footprint outside `docs/`:** No `evo` configuration (`.evo/`), candidate patches, or runtime skills are ever written to `paycrypto-me-primitives-php` or the protected `paycrypto-me-for-woocommerce` checkout.
- **Complete reversibility:** All ephemeral clones, isolated `CODEX_HOME` directories, container virtualenvs, and external gate scripts reside exclusively under `/var/tmp/eval-ai-tools/` and ephemeral `podman run --rm` containers, leaving zero persistent daemons or host packages.

---

## 10. Strictly Necessary Next Steps (Pending Human Decision)

1. **No `evo` adoption:** Do **not** install `evo`, add `.evo/` to any PayCrypto.Me repository, or integrate `evo` into CI/release workflows.
2. **Optional WooCommerce Issue #6 production follow-up (separate PR in `paycrypto-me-for-woocommerce`, human-approved):** If the project owner wishes to land the finalized Issue #6 implementation (`DB_VERSION = '3'`, `InvalidTerminalChildException.php`, `MAX_TERMINAL_DERIVATION_ATTEMPTS = 5`, `493` unit tests + docs), apply the reviewed patch from `/var/tmp/eval-ai-tools/phase3-handoff/stage-b.diff` in a WooCommerce feature branch, wrap the `PhpEcc` confirmation probe in `BitcoinAddressService::derive_public_child()` per Phase 4B `OCR-L1` F1 and add the native-infinity replay unit test per Phase 5 `OCR-L1` F1, then generate `src/trunk/tests/schema/v3.sql` via `php tests/bin/dump-schema.php` and verify `./scripts/schema-tests.sh` against real MySQL before release.
3. **Ephemeral cleanup (human confirmation required):** Confirm when ready to remove `/var/tmp/eval-ai-tools/` once any desired Issue #6 diff artifacts have been reviewed.
