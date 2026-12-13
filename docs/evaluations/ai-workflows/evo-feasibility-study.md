# Feasibility Study — `evo-hq/evo` (`v0.8.0`) Controlled A/B Pilot

> **Status:** Final (2026-12-12) — Cohort A (`Codex`: Arm A1 Baseline vs Arm A2 `evo v0.8.0`) complete; Cohort B (`Claude Opus 5.5 · High` Arm B1) audited; final recommendation issued below.
> **Authority:** Non-canonical engineering workflow evaluation — **not** a domain canonical, **not** a governed `PIPxxxxx`, and **not** authorization to install host packages, modify CI, or adopt `evo`.

---

## 1. Executive Summary & Recommendation

- **Recommendation (`adopt / expand pilot / defer / reject`):** **`REJECT` `evo-hq/evo` (`v0.8.0` @ `ef9d8695`) for PayCrypto.Me feature/bug-fix engineering workflows.**
  - *Re-evaluation trigger:* Revisit a future release **only** if PayCrypto.Me targets a quantitative scalar-optimization workload (e.g., cryptographic/codec throughput or fuzzing coverage) **and** upstream ships (1) read-only external gate enforcement, (2) native token/USD budget ceilings, and (3) safe non-`bypassPermissions` multi-agent dispatch.
- **Matched A/B Evidence (Cohort A — `codex-cli`, `gpt-6.2-astra / high`, Observed):**
  - **Arm A1 (Baseline without `evo`):** `gate.sh` **PASS** (`490/490`, `1,271` assertions), `benchmark.sh` **`8.0 / 8.0`**, `check-docs-drift.sh` **PASS**, `2` active iterations (`784.5s / 900s`).
  - **Arm A2 (With `evo v0.8.0`):** `exp_0000` (`0.0`) -> `exp_0001` (`8.0`, `500s`) -> `exp_0002` (`8.0`, `239s`, Stage B *confounded (non-causal)* per `D3`), `gate.sh` **PASS** (`493/493`, `1,286` assertions), `check-docs-drift.sh` **PASS**, total `739s / 900s`, dedicated Codex quota delta `-64%` 5h / `-10%` weekly.
  - **Incremental delta from `evo`:** **Zero correctness or review-quality gain** on a multi-constraint stateful defect, paired with **five observed Podman/PHP friction points** (§7.4) and **three structural security/governance gaps** (§§7.1–7.3).
- **Cross-Cohort Oracle Hazard (Cohort B — `Claude Opus 5.5 · High`, Observed):**
  - Arm B1 passed `gate.sh` on the first try (`518/518` tests, `+44` new tests without running PHPUnit), yet the schema-agnostic external `benchmark.sh` scored **`1.0 / 8.0`** — a confirmed false negative caused by Opus's stricter `HMAC-SHA512` tweak verification rejecting synthetic fault injection on a valid mainnet xpub. An autonomous `evo` loop would blindly `DISCARD` that valid defense-in-depth patch.
  - Subscription quota percentages are reported strictly per plan/bucket (dedicated Codex plan vs intermediate Antigravity third-party Claude bucket vs native Antigravity Gemini bucket) and are never equated across plans.

---

## 2. Pinned Environment, Versions & Artifact Integrity

| Surface | Verified Value (Observed) |
|---|---|
| Host OS & CLI tools | Linux, `podman 6.2.1`, `git 2.56.1`, `python3 3.14.10`, `gh 2.106.1`, `codex-cli 0.175.0` (zero host `docker/php/composer/go/uv/evo`) |
| Evaluation Primitives worktree | `work/issue-49-ai-workflow-eval` (branched from `a7ef662` during execution; rebased onto `main@f88bf1b` for [PR #51](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/51)) |
| Protected local checkouts | `paycrypto-me-primitives-php` and `paycrypto-me-for-woocommerce` (`main@5b7219d`) — untouched |
| Target Pilot B baseline | [`paycrypto-me/paycrypto-me-for-woocommerce`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce) `main` @ `5b7219dfb6304bec6ac1d9eb157025991235ce8d` |
| Ephemeral execution image | `localhost/paycrypto-plugin-release-tools:0.4.3` (`a2d2253a4c64`): PHP 8.3 (`gmp`, `gd`, `mysqli`, `pdo_sqlite`, `sqlite3`), Python 3.13.5, Git 2.47.3, Composer, WP-CLI, WP core `/usr/src/wordpress/` |
| Real DB image | `docker.io/library/mysql:8.0` (`6cd09145362d`) |
| `evo` source & runtime | [`evo-hq/evo`](https://github.com/evo-hq/evo) @ `ef9d8695b04a65e1aa958c94a987cbb0f2b6296f` (`v0.8.0`); pre-built `:ro` `/var/tmp/eval-ai-tools/evo-pydeps` (`flask`, `portalocker`, `pyyaml`, `requests`) via `PYTHONPATH=/evo/plugins/evo/src:/evo-pydeps python3 -m evo.cli` inside `podman run --rm --network=none` |
| Excluded adjacent packages | GEPA, EvoSkill/SkillClaw, EverOS/MemSkill, `verifiers` (not installed) |

---

## 3. Target Engineering Case & External Oracle

- **Target:** [`paycrypto-me/paycrypto-me-for-woocommerce#6`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6) — *Bug: deterministic invalid BIP32 child can permanently stall xpub address allocation*, touching `class-bitcoin-payment-processor.php`, `pay-crypto-me-db-statements-service.php`, and `class-bitcoin-address-service.php` at `5b7219d`.
- **Root defect:** `reserve_derivation_index_for_wallet()` selects `0` or `MAX(derivation_index) + 1` under a per-wallet advisory lock. On any `\Throwable` during `generate_address_from_xPub()` (including deterministic BitWasp `InvalidDerivationException` at terminal `0/{index}`), `resolve_derived_address()` deletes the reserved row via `release_derivation_index()` and rethrows — stalling all future orders on the same invalid index. Issue #6 leaves durable persistence design open.
- **External `:ro` oracle (`gate.sh` + `benchmark.sh`):** Fully specified and counter-proved on `5b7219d` (`gate.sh` `474/474`, `benchmark.sh` `0.0/8.0`) in [issue-6-external-gate-spec.md](issue-6-external-gate-spec.md). Both scripts live outside agent worktrees, protect all 44 baseline tests via `existing-tests.sha256`, and score Criteria `C1..C8` (`0.0..8.0`) strictly through public PHP contracts + BitWasp DI without requiring specific SQL table/column names.

---

## 4. Comparative Method & Anti-Contamination Protocol

1. **Dual-cohort isolation:**
   - **Cohort A (`codex-cli`, `gpt-6.2-astra / high`):** Matched A/B pair — **Arm A1 (Baseline)** followed by **Arm A2 (`evo v0.8.0`)** after Codex weekly quota reset.
   - **Cohort B (`Antigravity ACP`, `Claude Opus 5.5 · High`):** Independent **Arm B1 (Baseline)** in a fresh standalone clone (`/var/tmp/eval-ai-tools/pilot-b-opus-baseline`, zero visibility into Cohort A, `docs/evaluations/`, or the external gate). Arm B2 was not executed after the third-party weekly cap was reached during Arm B1; Cohort A serves as the primary matched A/B pair.
2. **Clone & credential isolation:** Every arm began from a standalone `5b7219d` clone (`origin` removed, `vendor/` copied from `wc-main-probe`), verbatim Issue #6 Stage A prompt (`D2`), hidden `:ro` oracle (only structured pass/fail output returned between turns), and separate isolated `CODEX_HOME` (`auth.json` + identical `config.toml`; host `~/.codex/` and `~/.evo/` checksum-verified untouched).
3. **Two-stage carryover control (`D3`):** **Stage A** ran autonomously with zero human hints within **Gate H1** caps; **Stage B** applied bounded human code-review steering. Arm A2 Stage B is explicitly tagged **confounded (non-causal)** because the same human pilot reviewed Arm A1 first.

---

## 5. Execution Summary & Observed Outcomes

### 5.1 Cohort A — Arm A1: Baseline Without `evo` (`codex-cli`, Observed)
- **Stage A (Iter 1, autonomous):** Reached working behavioral fix and tests (`gate.sh` **PASS** `484/484`; `benchmark.sh` **`8.0/8.0`** on rescore), then hit wall-clock timeout at **`420.3s`** during doc-drift verification prior to explicit schema evolution and doc updates (event JSONL not preserved for token accounting).
- **Stage B (Iter 2, human code review, 2026-12-11):** After a `3.714s` quota-window pause (`17:39:08Z`) and clean retry (`17:43:52Z`), `codex exec` completed with `exit 0` in **`364.169s`** (`2,245,702` input [`2,148,608` cached], `13,073` output [`1,621` reasoning]), applying all 4 review items: `DbInstaller::DB_VERSION = '3'` with explicit `status` column (`STATUS_ALLOCATED` / `STATUS_INVALID_TERMINAL`) + pre-upgrade fallback, dedicated `InvalidTerminalChildException.php`, `MAX_TERMINAL_DERIVATION_ATTEMPTS = 5`, and canonical doc updates (`GUIDE-PLUGIN-ARCHITECTURE.md`, `GUIDE-DB-SCHEMA-UPGRADE.md`).
- **Verification:** Post-`composer dump-autoload`: `gate.sh` **PASS** (`94` PHP files, `5` updated baseline test files with `0` weakened assertions, **`490` tests / `1,271` assertions**, `4` skipped, `9.934s`), `benchmark.sh` **`8.0/8.0`**, `check-docs-drift.sh` **PASS** (`13` docs, `AGENTS.md` `4,360 / 16,384` B). Real MySQL `v3.sql` generation remained outside the Arm A1 sandbox.

### 5.2 Cohort A — Arm A2: With `evo v0.8.0` (`codex-cli`, Observed, 2026-12-12)
- **Baseline (`exp_0000` @ `5b7219d`):** `COMMITTED`, `score = 0.0 / 8.0` (`474` tests, `0s` Codex).
- **Stage A (`exp_0001`, autonomous, `timeout 500`):** `codex exec` exited `124` at **`500s`** (`77` JSONL events; no `turn.completed` token count). `check-docs-drift.sh` **PASS**; `evo run exp_0001` **`COMMITTED` `8.0/8.0`** (`490` tests, `11` files `+508/-59`, `rank: 1`). Dedicated Codex quota delta: **5h `86% -> 43%` (`-43%`)**, **weekly `82% -> 75%` (`-7%`)**.
- **Stage B (`exp_0002`, human code review, `timeout 390`, *confounded (non-causal)* per `D3`):** `evo new --parent exp_0001` + `vendor/` copy; `codex exec` exited `0` in **`239s`** (`1,134,896` input [`1,074,944` cached, `59,952` uncached], `8,674` output [`1,297` reasoning]). `evo run exp_0002` attempt 1 regressed to `1.0` (`phpunitRc=2`) because `InvalidTerminalChildException.php` required `composer dump-autoload` before `--benchmark` ran; after running `composer dump-autoload`, attempt 2 **`COMMITTED` `8.0/8.0`** (**`493` tests / `1,286` assertions**, `4` skipped, `9.521s`, `check-docs-drift.sh` **PASS**, diff `16` repo files + `.evo/project.md`, `+634/-70`). Dedicated Codex quota delta: **5h `43% -> 22%` (`-21%`)**, **weekly `75% -> 72%` (`-3%`)** (Arm A2 total: **`-64%` 5h / `-10%` weekly**).

### 5.3 Cohort B — Arm B1: Cross-Model Control (`Claude Opus 5.5 · High`, Observed, 2026-12-11/12)
- **Execution:** Session 1 exhausted the intermediate Antigravity third-party 5-hour window (`100% -> 0%`, weekly `97% -> 47%`) during read-only investigation. Session 2 resumed neutrally, implemented the complete fix + `44` new unit tests without invoking PHPUnit, and hit the third-party weekly cap (`47% -> 0%`, reset `119h50m`) immediately before editing `GUIDE-PLUGIN-ARCHITECTURE.md`.
- **Independent `:ro` verification (`$0` LLM):** `composer dump-autoload` + `gate.sh` **PASS** on the first try (`97` PHP files, `0` weakened assertions, **`518` tests / `1,427` assertions**, `4` skipped, `10.438s`); `check-docs-drift.sh` **PASS**; **`benchmark.sh` scored `1.0 / 8.0`** (`C1` pass, `C2..C8` fail).
- **Root cause of `1.0 / 8.0` (confirmed oracle false negative):** Opus added independent BIP32 `HMAC-SHA512` tweak verification (`invalid_tweak_reason()` / `classify_bip32_tweak()`) requiring `IL == 0` or `IL >= SECP256K1_ORDER` before marking a terminal index permanently invalid. Because `benchmark-runner.php` injected a synthetic `InvalidDerivationException` on a mathematically valid mainnet xpub (`0 < IL < n`), Opus intentionally rejected the synthetic skip (`C2..C7 = 0.0`); `C8` missed only `migrationDoc` due to the weekly cap stop.

---

## 6. Quantitative & Qualitative Comparison (Observed Costs & Outcomes)

All values below are **observed** from run logs unless explicitly labeled **unavailable**.

| Metric | Cohort A — Arm A1: Baseline (`codex-cli`) | Cohort A — Arm A2: With `evo v0.8.0` (`codex-cli`) | Cohort B — Arm B1: Baseline (`Opus 5.5 · High`, Stage A only) |
|---|---|---|---|
| Hard Gate (`gate.sh`) | Stage A: **PASS** (`484`) / Stage B: **PASS** (`490`, `1,271` asserts) | `exp_0001`: **PASS** (`490`) / `exp_0002`: **PASS** (`493`, `1,286` asserts, after autoload) | **PASS** first try (**`518`**, `1,427` asserts, `+44` tests) |
| Graduated score (`benchmark.sh`) | Stage A: **`8.0`** / Stage B: **`8.0`** | `exp_0000`: `0.0` -> `exp_0001`: **`8.0`** -> `exp_0002`: **`8.0`** (`1.0` pre-autoload) | **`1.0 / 8.0`** (confirmed harness false negative via `HMAC-SHA512` double-check) |
| Docs drift (`check-docs-drift.sh`) | Stage A: timeout / Stage B: **PASS** | `exp_0001`: **PASS** / `exp_0002`: **PASS** | **PASS** (canonical doc edit halted at cap) |
| Iterations / `evo` experiments | `2` active (`1` A + `1` B; `+1` `3.7s` quota wait) | `3` `COMMITTED` (`exp_0000..0002`), `0` `DISCARDED` (`exp_0002` took `2` `evo run` attempts) | `1` Stage A across `2` sessions (stopped at weekly cap) |
| Wall-clock duration | `420.3s` + `364.2s` = **`784.5s / 900s`** | `500s` + `239s` = **`739s / 900s`** | Split across 2 sessions (unavailable as single wall-clock) |
| Tokens, quota & USD cost | Stage A tok: **unavailable**; Stage B: `2,245,702` in / `13,073` out (`~37%` dedicated Codex 5h window); USD: **unavailable** | Stage A tok: **unavailable** (`-43%` 5h / `-7%` wk); Stage B: `1,134,896` in / `8,674` out (`-21%` 5h / `-3%` wk); total dedicated Codex: **`-64%` 5h / `-10%` wk**; USD: **unavailable** | Tokens/USD: **unavailable**; third-party Claude bucket (intermediate Antigravity plan): 5h `100%->0%`, weekly `97%->0%` |
| Engineering & steering quality | Clean `DB_VERSION = '3'`, dedicated exception, bounded retries (`5`), canonical docs in 1 Stage B pass (`14` files, `+528/-56`) | Equivalent final design (`16` repo files + `.evo/project.md`, `+634/-70`), Stage B **confounded (non-causal)** per `D3` | Strong defense-in-depth (`HMAC-SHA512` check + `44` tests); never ran PHPUnit; halted before doc edit |

---

## 7. Security, Isolation, Permissions & Gate Integrity Audit

Source inspection of `evo@ef9d8695b04a65e1aa958c94a987cbb0f2b6296f` (`v0.8.0`) and container counter-proofs established three structural gaps that governed Phase 3 execution and drive the `REJECT` verdict:

### 7.1 Zero Worktree Gate Protection (Observed & Empirically Counter-Proved)
- **Evidence:** `evo run` executes `{worktree}` commands via `sh -c` and auto-commits passing runs **before** any advisory `post` verifier review (`plugins/evo/agents/verifier.md:56`). In an isolated Podman counter-proof where `app.php` stayed broken while an in-worktree `test_gate.php` was weakened, `evo run` recorded `COMMITTED exp_0001 1.0`.
- **Mitigation:** External `:ro` oracle (`gate.sh` + `benchmark.sh` + `existing-tests.sha256`) stored outside agent worktrees.

### 7.2 Opt-Out Telemetry, Version-Check Egress & Background Dashboard Daemon (Observed)
- **Evidence:** Opt-out telemetry to `telemetry.evo-hq.com` (`telemetry.py:31-32,103-111`), 24h PyPI polling (`version_check.py:24,98-118`), and a detached Flask dashboard on `127.0.0.1:8080` spawned by `evo init` (`cli.py:409-416`).
- **Mitigation:** `EVO_TELEMETRY=0 DO_NOT_TRACK=1 EVO_SKIP_VERSION_CHECK=1` inside `podman run --rm --network=none` (auto-reaping the daemon on exit).

### 7.3 Host/Orchestrator Asymmetry, Hook Execution & No Native Cost Caps (Observed)
- **Evidence:** `evo dispatch` supports **only** `claude-code` (`dispatch.py:372,571`) with `--permission-mode bypassPermissions` (`hosts/claude_fork.py:241`). Codex relies on prose loops (`skills/optimize/SKILL.md:106`, prompt-only `budget`/`stall`) and base64 `node -e eval(...)` hooks (`host_install/codex.py:62,220,445`). `core.py` enforces only finite scalar `score`, `max_attempts`, and `--per-exp-timeout` — zero native token or USD caps.
- **Mitigation:** `--no-trust-hooks`, untouched host `~/.codex/`, and outer orchestrator iteration/wall-clock caps.

### 7.4 Observed `evo` Operational Friction in Podman (Arm A2)
1. **Missing Python deps:** Required pre-built `:ro` `evo-pydeps` injected via `PYTHONPATH`.
2. **Same-path bind-mount & `safe.directory`:** Required identical host/container paths plus `safe.directory='*'` so git worktree pointers resolved across host `codex exec` and container `evo`.
3. **Gitignored `vendor/`:** Every `evo new` worktree lacked `src/trunk/vendor/`, requiring explicit `cp -a`.
4. **`--benchmark` before `--gate` order:** Placing `composer dump-autoload` only in `--gate` caused `exp_0002` attempt 1 to score `1.0` (`phpunitRc=2`) after moving `InvalidTerminalChildException.php`, requiring manual pre-run autoloading.
5. **Strict benchmark contract & daemon:** Required `{worktree}` and `> "$EVO_RESULT_PATH"`, while `evo init` spawned a background Flask supervisor.

---

## 8. Methodological Limitations, Carryover Bias & Operational Risks

1. **Sample size (`N = 1`):** Evaluates one multi-constraint stateful defect (`paycrypto-me-for-woocommerce#6`); results measure operational mechanics, gate integrity, and friction on this task class rather than universal statistical superiority.
2. **Carryover & timeout variance (`D3`):** Arm A2 Stage A used a `500s` timeout (vs `420.3s` in Arm A1 Stage A), allowing `exp_0001` to complete doc edits before timing out; Arm A2 Stage B (`exp_0002`, `239s`) is explicitly tagged **confounded (non-causal)** because the same human pilot already knew the Arm A1 Stage B review structure.
3. **Codex CLI surface vs `claude-code` `evo dispatch`:** Because `evo v0.8.0` limits `evo dispatch` to `claude-code --permission-mode bypassPermissions`, Arm A2 evaluated `evo`'s Codex-compatible `init`/`new`/`run`/`frontier` loop under controlled orchestration rather than granting unrestricted permissions.
4. **Stage A token gaps & subscription quota saturation (Cohort A):** Both Arm A1 (`420.3s`) and Arm A2 (`500s`) timed out in Stage A before emitting `turn.completed` token counts. On dedicated Codex `gpt-6.2-astra / high`, single high-effort turns consumed `21%–43%` of the 5-hour window (`~37%` in Arm A1 Stage B; `64%` across Arm A2's two turns). (The `0%` weekly cap observed after Arm A1 resulted cumulatively from other parallel Codex sessions during the same week, not solely from the two Issue #6 turns.) Multi-experiment `evo` loops (`3+` turns) therefore carry high 5-hour quota saturation risk.
5. **Plan/bucket fairness (Cohort A vs Cohort B):** Cohort A ran on a dedicated Codex plan; Cohort B ran on a third-party Claude bucket bundled inside an intermediate Antigravity plan (distinct from Antigravity's native Gemini bucket). Quota percentages are factual capacity observations per plan, never cross-model price comparisons.
6. **Automated oracle false-negative hazard:** Cohort B Arm B1 proved empirically that even a schema-agnostic black-box scorer can reject a stronger defense-in-depth design (`1.0 / 8.0` despite `518/518` tests), showing graduated benchmarks cannot replace senior engineering review.

---

## 9. Reproduction, Cleanup & Reversibility

- **Zero footprint outside `docs/`:** No `.evo/` config, candidate patches, or runtime skills were written to `paycrypto-me-primitives-php` or the protected `paycrypto-me-for-woocommerce` checkout.
- **Full reversibility:** All temporary clones, isolated `CODEX_HOME` directories, `evo-pydeps`, and gate scripts reside solely under `/var/tmp/eval-ai-tools/` and ephemeral `podman run --rm` containers, with zero persistent host daemons or packages.

---

## 10. Next Steps & Follow-Up Status

1. **No `evo` adoption:** Do **not** install `evo`, add `.evo/` to any PayCrypto.Me repository, or integrate `evo` into CI/release workflows.
2. **WooCommerce Issue #6 production PR (opened, awaiting owner release/E2E review):** The finalized Arm A2 patch plus all three live `OCR-L1` findings from [issue-49-open-code-review.md §4](issue-49-open-code-review.md#4-empirical-benchmark-results-delegation-vs-control-vs-native) (guarded `PhpEcc` probe in `derive_public_child()`, 2 native-fallback unit tests in `BitcoinAddressServiceTest.php`, and authentic `src/trunk/tests/schema/v3.sql` generated via `tests/bin/dump-schema.php`) have been opened in [`paycrypto-me/paycrypto-me-for-woocommerce#7`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/pull/7) and verified (`495/495` unit, `23/23` no-GMP, `38/38` real MySQL `8.0.46` integration, `8.0/8.0` external benchmark, `check-docs-drift.sh`, `check-i18n-conventions.sh`).
3. **Ephemeral cleanup (pending human confirmation):** Retain `/var/tmp/eval-ai-tools/` until the project owner confirms removal after reviewing PR #51 and WooCommerce PR #7.
