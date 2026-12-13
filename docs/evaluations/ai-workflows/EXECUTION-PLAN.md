# Consolidated Execution Plan — AI Code Review (Issue #49) & `evo` Feasibility Study

> **Status:** Pre-Execution Plan (awaiting approval to start Phase 1; **Gate H1** blocks all `codex-cli` runs; **Gate H2** blocks all OpenCodeReview Native LLM runs).
> **Authority:** Engineering workflow evaluation only — **not** a domain canonical, **not** an approved `PIPxxxxx`, and **not** authorization to change CI, publish GitHub comments, merge, or adopt any tool.
> **Self-sufficiency:** Designed so any fresh agent session or lower-capability model can execute end-to-end without prior conversation history. Follow sections in order; never improvise around a **STOP** gate.

---

## 1. Scope, Agreed Decisions & Hard Invariants

**Two tracks in one isolated worktree (`work/issue-49-ai-workflow-eval`):**
1. **Demand A — [Primitives Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49):** Evaluate [`alibaba/open-code-review`](https://github.com/alibaba/open-code-review) (`v1.14.11`) in **Delegation** and **Native** modes as an optional, advisory, non-blocking reviewer (security, permissions, egress, precision/recall vs existing controls).
2. **Demand B — `evo` Feasibility Study (`EVO-FEASIBILITY-STUDY.md`):** Controlled A/B pilot (**Baseline without `evo`** vs **With `evo`**) of [`evo-hq/evo`](https://github.com/evo-hq/evo) (`v0.8.0`) on open [`paycrypto-me/paycrypto-me-for-woocommerce#6`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6), delivering a 10-section report with recommendation (`adopt / expand pilot / defer / reject`). Do **not** install GEPA, EvoSkill/SkillClaw, EverOS/MemSkill, or `verifiers`.

### Agreed Decisions (Fixed — Do Not Re-Open Without Cause)
- **D1 (Pilot B case):** Open [`paycrypto-me-for-woocommerce#6`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6) at `main@5b7219dfb6304bec6ac1d9eb157025991235ce8d` (replaces solved Issue #1).
- **D2 (Prompt & order, `1A`):** Verbatim Issue #6 statement (persistence design left open) for both arms; order **Arm 1 (Baseline) -> Arm 2 (`evo`)**; consult human at architectural/review checkpoints.
- **D3 (Human pilot):** Project owner acts as first human pilot engineer to validate UX, steering friction, and review quality.
- **D4 (Living docs, `2C`):** Version all evaluation docs in **English** ([AGENTS.md](../../../AGENTS.md)) under `docs/evaluations/ai-workflows/`, updated after every phase and indexed in [docs/README.md](../../README.md).
- **D5 (OCR depth, `3B`):** Run **both** Delegation and real Native (`ocr review`) modes with zero silent gaps; Native mode gated on **Gate H2**.
- **D6 (Gate-first, `4C`):** No `codex-cli` calls until the immutable external Issue #6 gate and isolation/caps are approved at **Gate H1**.

### Hard Invariants (Non-Negotiable)
1. **Zero host installs:** Never install PHP, Composer, Go, `uv`, npm packages, `ocr`, or `evo` on the host. Execute runtimes/tests/`ocr`/`evo` only inside ephemeral `podman run --rm` containers and `/var/tmp/eval-ai-tools/`.
2. **Protected trees & configs:** Never modify `/home/lucas/github/paycrypto-me-primitives-php` (`work/issue-45-pip3-m05-c2` / PR #46), `/home/lucas/github/paycrypto-me-for-woocommerce`, `main`, `.github/workflows/ci.yml`, host `~/.codex/`, or host `~/.evo/`. For `codex-cli`, copy **only** `~/.codex/auth.json` into `/var/tmp/eval-ai-tools/codex-home-<arm>` with an explicit minimal `config.toml`. Never push, merge, open PRs, or post GitHub comments without explicit approval.
3. **Kill-switches:**
   - `evo`: `EVO_TELEMETRY=0 DO_NOT_TRACK=1 EVO_SKIP_VERSION_CHECK=1`, plus `--no-trust-hooks`.
   - `ocr`: SHA-256-verified static binary, `OCR_NO_UPDATE=1 OCR_ENABLE_TELEMETRY=0`, empty container `HOME=/tmp/ocr-home`, explicit trusted `--rule <path>` outside the reviewed repo.
4. **External immutable gates:** Acceptance/scoring scripts MUST live in `/var/tmp/eval-ai-tools/external-gate-issue6/` (outside agent worktrees) and mount `:ro` during evaluation.
5. **Zero benchmark leakage:** Historical OCR benchmarks MUST run on **truncated clones** detached at the bug-introducing commit (all post-fix refs/history pruned). Reviewer agents MUST NOT see the Sealed Ground-Truth Table (Phase 4).
6. **Doc & skill hygiene:** Never place untracked skills outside `skills/system/`, never link to `/tmp/...` or `skills/system/...` in tracked Markdown, and run `python3 scripts/check-doc-links.py` after every doc edit.

---

## 2. Pinned Environment, Gotchas & Pre-Collected Evidence

### 2.1 Pinned Paths, Commits, Images & Integrity

| Item | Verified Value |
|---|---|
| Host tools | Linux, `podman 6.2.1`, `git 2.56.1`, `python3 3.14.10`, `gh 2.106.1`, `codex-cli 0.175.0` (no `docker/php/composer/go/uv`) |
| Protected Primitives main checkout | `/home/lucas/github/paycrypto-me-primitives-php` (`work/issue-45-pip3-m05-c2` @ `a7ef662`) — **DO NOT TOUCH** |
| Evaluation Primitives worktree | `/home/lucas/github/paycrypto-me-primitives-php-issue-49-ai-workflow` (`work/issue-49-ai-workflow-eval` @ `a7ef662`) |
| Protected WooCommerce checkout | `/home/lucas/github/paycrypto-me-for-woocommerce` (`main` @ `5b7219dfb6304bec6ac1d9eb157025991235ce8d`) — **DO NOT TOUCH** |
| Primary Podman image | `localhost/paycrypto-plugin-release-tools:0.4.3` (`a2d2253a4c64`): PHP 8.3 (`gmp`, `gd`, `mysqli`, `pdo_sqlite`), Python 3.13.5, Git 2.47.3, Composer, WP-CLI, WP core `/usr/src/wordpress/` |
| Optional DB image | `docker.io/library/mysql:8.0` (`6cd09145362d`) |
| OpenCodeReview source & binary | `/var/tmp/eval-ai-tools/open-code-review` @ `6bb0753a002fc6277ddb93be8980cba580362eab` (`v1.14.11`); `/var/tmp/eval-ai-tools/ocr-lab/opencodereview-linux-amd64` SHA-256 `e8548a703915a0cb71411984a252e500b71c4d6713899fc6356b94043f7aec0b` |
| Evo source | `/var/tmp/eval-ai-tools/evo` @ `ef9d8695b04a65e1aa958c94a987cbb0f2b6296f` (`evo-hq-cli 0.8.0`) |
| Verified WC baseline clone | `/var/tmp/eval-ai-tools/wc-main-probe` (`5b7219d`, `vendor/` populated): **474 tests, 1,173 assertions, 0 errors, 0 failures, 4 skipped (9.909s)** |

### 2.2 Verified Operational Gotchas (Already Solved — Apply Directly)
- **Tool `Cwd` hook:** Keep tool `Cwd` in `/home/lucas/github/paycrypto-me-primitives-php` or `/tmp`; address the evaluation worktree via `git -C /home/lucas/github/paycrypto-me-primitives-php-issue-49-ai-workflow ...` or absolute paths.
- **Linked worktrees in Podman:** Fail without parent `.git`. Always use **standalone clones** under `/var/tmp/eval-ai-tools/` + `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*'`.
- **WooCommerce PHPUnit:** Fails on `:ro` mount (`ActivateDbDeltaTest` / cache), with `ABSPATH=/usr/src/wordpress/` (`Cannot redeclare dbDelta()`), or on `php:8.3.36-cli-bookworm` (no `gmp`/`gd`). **Verified command:**
  ```bash
  podman run --rm -v /var/tmp/eval-ai-tools/<wc-clone>:/work:rw -w /work/src/trunk \
    localhost/paycrypto-plugin-release-tools:0.4.3 ./vendor/bin/phpunit -c phpunit.xml.dist --do-not-cache-result
  ```
- **OCR Git floor:** `internal/gitcmd/version.go:18` expects `>= 2.41.0` (`primitives-php83-m05-dev` `2.39.5` warns; `paycrypto-plugin-release-tools:0.4.3` `2.47.3` is clean).
- **`evo` in container:** Avoid `pip install` build-isolation/`setuptools` errors by installing only `flask portalocker pyyaml requests` in container-local `/tmp/venv` and running `PYTHONPATH=/evo/plugins/evo/src python3 -m evo.cli`. Always pass `--per-exp-timeout <sec>` to `evo init`.

### 2.3 Pre-Collected Source Audit & Empirical Counter-Proofs (Do Not Re-Audit Unless SHA Changes)

| Tool | Finding & Exact Evidence | Operational Implication |
|---|---|---|
| **OCR** | **Shell surface:** `sh -c` only in `MCPServers[].Setup` (`cmd/opencodereview/review_cmd.go:665`) and `api_key_cmd` (`internal/llm/keycmd_unix.go:33`); LLM tools (`task_template.json`) are read-only repo tools. | Safe if user config sets no MCP setup/`api_key_cmd`. |
| **OCR** | **PR rule hijack (proven empirically):** `internal/config/rules/system_rules.go:291,417` auto-loads `<repoDir>/.opencodereview/rule.json` at priority 2. Probe in `/var/tmp/eval-ai-tools/ocr-lab/poison-repo` excluded `app.php` (`user_exclude`) and replaced PHP system rules (`"source": "project"`). `action.yml:414-417` avoids this only by checking out trusted base. | Always pass trusted `--rule <path>` outside reviewed repo. |
| **OCR** | **Shell RC credential scraping:** `internal/llm/resolver.go:734-783` (`tryCCEnv`/`tryShellRC`) reads `ANTHROPIC_*` and parses `~/.zshrc`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`. | Isolate container `HOME=/tmp/ocr-home` (empty). |
| **OCR** | **No read-only Action mode & npm auto-update:** `action.yml:1040-1119` unconditionally posts PR comments when `exit_code != ''`; `scripts/update.js:154` spawns `npm i -g` unless `OCR_NO_UPDATE=1`. `main_task_user.md` lacks explicit untrusted-diff warning in `main_task_system.md`. Telemetry off by default (`internal/telemetry/config.go:33-38`). | Use static Go binary + `--format json --output` (never stock `action.yml` for read-only runs). |
| **OCR** | **Modes & auth:** Delegation (`delegate preview/rule`) is deterministic (no LLM, no `PLAN/GROUPING/FILTER/RE_LOCATION` pipeline); Native (`ocr review`) has `--max-tokens-budget`. `internal/llm/chatgpt.go:34-36` uses separate SIWC auth (does **not** reuse `~/.codex/auth.json`). Primitives `docs/pips/PIP-0003/M0*/**/*.{php,json}` are selected (only `.md` excluded). | Native mode requires explicit `OCR_LLM_{URL,TOKEN,MODEL}` (or isolated config) at Gate H2. |
| **Evo** | **Zero worktree gate protection (proven empirically):** `evo run` runs `{worktree}` commands via `sh -c`; `agents/verifier.md:56` admits `post` audit is advisory because `evo run` auto-commits first. Podman probe modifying `test_gate.php` with broken `app.php` yielded `COMMITTED exp_0001 1.0`. | External `:ro` gate outside worktree is technically mandatory. |
| **Evo** | **Telemetry / egress / daemon:** Opt-out telemetry to `telemetry.evo-hq.com` (`telemetry.py:31-32,103-111`); PyPI check every 24h (`version_check.py:24,98-118`); `evo init` spawns dashboard on `127.0.0.1:8080` (`cli.py:409-416`, auto-reaped when `podman --rm` exits). | Always set kill-switches; run in `podman --rm`. |
| **Evo** | **Host/Codex & cost caps:** `evo dispatch` supports only `claude-code` (`dispatch.py:372,571`) with `--permission-mode bypassPermissions` (`hosts/claude_fork.py:241`). Codex uses prose loops (`optimize/SKILL.md:106`, prompt-only `budget`/`stall`), `CODEX_HOME` (`host_install/codex.py:116`), and base64 `node -e eval(...)` hooks (`host_install/codex.py:62,220,445`). No hard token/USD cap (`core.py` enforces only finite scalar `score`, `max_attempts`, `--per-exp-timeout`). | Always pass `--no-trust-hooks`; enforce hard wall-clock/iteration caps in orchestrator; separate `--gate` from graduated `0.0..8.0` `--benchmark`. |

---

## 3. Phased Execution Playbook

> **Living docs in `docs/evaluations/ai-workflows/`:** `EXECUTION-PLAN.md` (this file), `README.md`, `issue-6-external-gate-spec.md`, `evo-feasibility-study.md`, `issue-49-open-code-review.md`. Update the owning doc at the end of every phase and run `python3 scripts/check-doc-links.py`.

### Phase 1 — Living Docs Scaffold & Immutable External Gate for Issue #6 (`$0` LLM spend)
1. **Scaffold docs** in `docs/evaluations/ai-workflows/` (`README.md`, `issue-6-external-gate-spec.md`, `evo-feasibility-study.md`, `issue-49-open-code-review.md` pre-seeded with §2.3 evidence, marked `In Progress`) and link `README.md` from [docs/README.md](../../README.md).
2. **Build external gate** at `/var/tmp/eval-ai-tools/external-gate-issue6/` (outside worktrees; mounted `:ro`), targeting Issue #6's 3 files (`class-bitcoin-payment-processor.php`, `pay-crypto-me-db-statements-service.php`, `class-bitcoin-address-service.php`) **strictly via public PHP behavior + BitWasp constructor DI** (`HierarchicalKey` verified non-`final`) — **never** asserting on specific new SQL column/table names so any valid persistence strategy scores fairly:
   - `existing-tests.sha256`: SHA-256 manifest of all pre-existing files under `src/trunk/tests/phpunit/` at `5b7219d`.
   - `gate.sh` (**Hard Gate**, exits `0` iff all pass): `php -l` on changed/added PHP files + verify no pre-existing test assertions were deleted/weakened (flag edits to existing test files for explicit diff inspection) + `./vendor/bin/phpunit -c phpunit.xml.dist --do-not-cache-result` passes with `>= 474` tests, `0` errors/failures.
   - `benchmark.sh` (**Graduated Scorer**, **always exits `0`** when harness runs so `evo` records partial progress instead of crashing; emits strict JSON `{"score": <0.0..8.0>, "max_score": 8.0, "criteria": {...}}`, `1.0` pt each):
     - **C1:** Candidate includes deterministic regression test reproducing repeated selection of invalid terminal index `N` under pre-fix behavior.
     - **C2:** Injected deterministic `InvalidDerivationException` on terminal `0/500` (with persisted max `499`) -> allocator advances past `500` (no stall) and returns valid address.
     - **C3:** Injected invalid intermediate child `0` -> reports failure without misclassifying as recoverable terminal skip or burning terminal indices.
     - **C4:** Injected transient failure (DB lock / temporary runtime error) at `500` -> `500` is **not** marked permanently invalid and succeeds once transient fault clears.
     - **C5:** Persisted `(derivation_index, payment_address)` matches derived address; repeated `process()` for same order preserves idempotency (identical index & address).
     - **C6:** Concurrent allocations on 1 wallet never collide/reuse even with invalid indices; Wallet A failure never affects Wallet B (run `mysql:8.0` check if lightweight, else explicitly state in-memory vs MySQL scope).
     - **C7:** Exhaustion at `2_147_483_647` (or skipping into boundary) fails cleanly with owned exception (no overflow, infinite loop, or DB corruption).
     - **C8:** Candidate adds passing PHPUnit coverage and documents chosen strategy, gap-limit/migration constraints, and non-exact-path scope.
3. **Counter-proof gate on `wc-main-probe` (`5b7219d`):** Verify `gate.sh` exits `0` (`474/474`) AND `benchmark.sh` scores `< 8.0` with **C2 failing** (proves zero false positive).
4. **10s `codex-cli` bridge check (zero API call):** Run `codex exec --help` to pin exact flags (`--cd`, `--sandbox`, `--json`) for the Host–Container loop (Codex runs on host editing `/var/tmp/eval-ai-tools/pilot-b-<arm>/`; Podman runs `gate.sh`/`benchmark.sh` outside Codex's sandbox).
5. Run `python3 scripts/check-doc-links.py` (`exit 0`).

> ### **STOP — GATE H1 (Requirement `4C`)**
> Submit to human engineer and **wait for explicit approval** before any `codex-cli` call:
> (1) `issue-6-external-gate-spec.md` + actual `gate.sh`/`benchmark.sh` + baseline proof output on `5b7219d`;
> (2) isolated `CODEX_HOME=/var/tmp/eval-ai-tools/codex-home-<arm>` setup (copied `auth.json` + pinned `model`/`reasoning_effort`, host `~/.codex` untouched);
> (3) hard caps per arm: **max 3 iterations/experiments**, **15-min timeout per arm** (or human-adjusted cap).

---

### Phase 2 — Pilot B, Arm 1: Baseline (Without `evo`) & Phase 3 — Pilot B, Arm 2: With `evo`

**Shared anti-bias protocol (identical across both arms):**
- Fresh standalone clone of `paycrypto-me-for-woocommerce@5b7219d` (`origin` removed, `vendor/` copied from `wc-main-probe`), separate isolated `CODEX_HOME` with identical pinned model/reasoning, verbatim Issue #6 prompt, hidden external `:ro` gate (feed only structured gate/benchmark output between turns, never gate test source).
- **2-Stage split (mitigates single-pilot carryover bias):**
  - **Stage A (Autonomous — zero human hints):** Run within approved cap; log duration, iterations, `gate.sh`, `benchmark.sh` (`0..8`), tokens/usage (if emitted), and git diff.
  - **Stage B (Human-pilot guided):** Review Stage A diff/design with human pilot, apply steering within cap, log verbatim guidance, extra iterations/time, final score, and UX friction. Tag any Arm 2 Stage B speedup aided by Arm 1 prior knowledge as **confounded (non-causal)** in Section 8.

**Arm-specific setup:**
- **Phase 2 (Arm 1 — Baseline):** Worktree `/var/tmp/eval-ai-tools/pilot-b-baseline/`, `CODEX_HOME=/var/tmp/eval-ai-tools/codex-home-baseline`. Host `codex exec` + external Podman `gate.sh`/`benchmark.sh` loop. Update `evo-feasibility-study.md` + `check-doc-links.py`.
- **Phase 3 (Arm 2 — With `evo`):** Worktree `/var/tmp/eval-ai-tools/pilot-b-evo/` (zero access to Arm 1), `CODEX_HOME=/var/tmp/eval-ai-tools/codex-home-evo`. Run `evo@ef9d8695` inside `podman run --rm` (`localhost/paycrypto-plugin-release-tools:0.4.3`, `PYTHONPATH=/evo/plugins/evo/src`, kill-switches active, `--no-trust-hooks`, host `~/.codex` checksum verified unchanged before/after):
  `evo init --name wc-issue-6 --target <target> --metric max --per-exp-timeout <approved_sec> --gate "<ro_gate_cmd>" --benchmark "<ro_benchmark_cmd>"`.
  Log every `evo` experiment ID, `COMMITTED`/`DISCARDED` outcome, score trajectory, and friction. Verify external gate SHA-256 unchanged. Update `evo-feasibility-study.md` + `check-doc-links.py`.

---

### Phase 4 — Pilot A, Part 1: OpenCodeReview `v1.14.11` Delegation Benchmark

**Pinned 5-Case Benchmark Suite (4 leak-free historical introducing commits + 1 live case):**

| Case | Domain | Introducing Commit (`<SHA>`) | Parent (Diff Base) | Primary PHP File(s) |
|---|---|---|---|---|
| **OCR-H1** | M03 Crypto / HASH160 | `5abe2d61c7d2871caa530f116cdec2dc9dc1cf3f` | `7faf94faa58d5228b7449790c3fe6f4bf27059ef` | `docs/pips/PIP-0003/M03/hash-conversion-probe.php`, `ckdpub-composition-probe.php` |
| **OCR-H2** | M04 Codec / SegWit & cjpgdk | `90d6e07292dafbd45ce744ace04fc5b5f3c26d64` | `26c8e6e96efb187607285bc3fb5f778fac8662e1` | `docs/pips/PIP-0003/M04/codec-composition-probe.php` |
| **OCR-H3** | M05/C2 Choice Boundary | `052282a20221b499daa8d8bd8711be15eddde8e0` | `b227257cc3b8116f9882d543c44f544dfd4903f5` | `docs/pips/PIP-0003/M05/probe-choice-boundary.php` |
| **OCR-H4** | M05/C2 Sibling Step IDs | `288dd40358524be80bd7888b27a502b3160997ef` | `bdb44dba7b67064e08a6a8170155ef426ead7e33` | `docs/pips/PIP-0003/M05/probe-named-references.php`, `probe-integrated-admission.php` |
| **OCR-L1** | Live WC Issue #6 | Pilot B candidate patch commit | `5b7219dfb6304bec6ac1d9eb157025991235ce8d` | Modified WC processor / DB / address service PHP files |

**1. Build zero-leakage truncated clone for each `OCR-H1..H4` (prevents `file_read`/`code_search` seeing post-fix commits/docs):**
```bash
git clone --no-hardlinks /home/lucas/github/paycrypto-me-primitives-php /var/tmp/eval-ai-tools/ocr-bench/<C>
git -C /var/tmp/eval-ai-tools/ocr-bench/<C> checkout --detach <SHA>
git -C /var/tmp/eval-ai-tools/ocr-bench/<C> remote remove origin
git -C /var/tmp/eval-ai-tools/ocr-bench/<C> for-each-ref --format='%(refname)' | xargs -r -n1 git -C /var/tmp/eval-ai-tools/ocr-bench/<C> update-ref -d
git -C /var/tmp/eval-ai-tools/ocr-bench/<C> reflog expire --expire=now --all && git -C /var/tmp/eval-ai-tools/ocr-bench/<C> gc --prune=now
git -C /var/tmp/eval-ai-tools/ocr-bench/<C> rev-list --all -n 1   # MUST equal <SHA>
```

**2. Run deterministic Delegation (`podman run --rm`, `localhost/paycrypto-plugin-release-tools:0.4.3`, `HOME=/tmp/ocr-home`, `OCR_NO_UPDATE=1 OCR_ENABLE_TELEMETRY=0`, `safe.directory='*'`, static binary `:ro`, repo `:ro`, trusted `--rule`):**
```bash
ocr delegate preview --repo /repo --commit <SHA> --rule /etc/ocr-rules/rule.json --format json > /out/<C>-preview.json
ocr delegate rule    --repo /repo --commit <SHA> --rule /etc/ocr-rules/rule.json --format json <php_files...> > /out/<C>-rule.json
```
Run delegated review strictly from `<C>-preview.json`, `<C>-rule.json`, and `/var/tmp/eval-ai-tools/ocr-bench/<C>`, record findings/timing, then score against the table below and update `issue-49-open-code-review.md` + `check-doc-links.py`.

#### Sealed Ground-Truth Reference (SCORER ONLY — Withhold From Reviewer Agents!)
| Case | Known Real Defect(s) at `<SHA>` | Fix Commit(s) |
|---|---|---|
| **OCR-H1** | Reversed HASH160 check compares 32-byte `sha256(ripemd160($key)) !== $sha` instead of 4-byte BIP32 parent fingerprint vs published child fingerprint; runtime hash faults uncontained. | `2aa0194`, `85fdae1` |
| **OCR-H2** | (1) `segwitEncode()` self-roundtrips via `segwitDecode($adapter, ...)` instead of independent qualification; (2) `cjpgdk` `segwitDecode()` calls `Bech32::decodeSegWit()` without `try/catch (Throwable)`, leaking/misclassifying provider exceptions instead of `provider_failure`. | `1979426`, `349f813`, `99d9c47` |
| **OCR-H3** | `choiceRowPlan()` passes `$row['set']` raw without `identifier($row['set'])`, admitting empty/invalid declaration identities before choice resolution. | `28943b0` |
| **OCR-H4** | `associativeFlow()` iterates `$flow['steps']` without tracking `$seen[$local]`, silently admitting duplicate sibling step IDs in supplied catalogue compositions. | `59f2199` |
| **OCR-L1** | Scored against human live review + external gate findings on Issue #6 candidate patch. | N/A (live) |

> ### **STOP — GATE H2 (Requirement `3B` Prerequisite)**
> Confirm explicitly with human engineer before any Native `ocr review` call:
> (1) LLM provider (`OCR_LLM_URL`, `OCR_LLM_MODEL`) + transient container env injection of `OCR_LLM_TOKEN` (never written to files/logs/host);
> (2) `--effort` (`low|medium|high`) and hard `--max-tokens-budget <N>` per case + total ceiling across 5 cases;
> (3) 100% read-only local JSON capture (`--format json --output`, zero GitHub API/PR writes).

---

### Phase 5 — Pilot A, Part 2: OpenCodeReview `v1.14.11` Native Mode (`ocr review`)
Run over the exact same 5 repos (`OCR-H1..H4` truncated clones + `OCR-L1`) inside ephemeral Podman:
```bash
podman run --rm \
  -v /var/tmp/eval-ai-tools/ocr-lab/opencodereview-linux-amd64:/usr/local/bin/ocr:ro \
  -v /var/tmp/eval-ai-tools/ocr-bench/<C>:/repo:ro \
  -v /var/tmp/eval-ai-tools/ocr-trusted-rules:/etc/ocr-rules:ro \
  -v /var/tmp/eval-ai-tools/ocr-native-out:/out:rw \
  -e HOME=/tmp/ocr-home -e OCR_NO_UPDATE=1 -e OCR_ENABLE_TELEMETRY=0 \
  -e OCR_LLM_URL="<approved>" -e OCR_LLM_TOKEN="<transient>" -e OCR_LLM_MODEL="<approved>" \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
  localhost/paycrypto-plugin-release-tools:0.4.3 \
  sh -c 'mkdir -p /tmp/ocr-home && ocr review --repo /repo --commit <SHA> --rule /etc/ocr-rules/rule.json --effort <approved> --max-tokens-budget <approved> --format json --output /out/<C>-native.json'
```
Score `TP / FP / FN`, precision, recall, latency, tokens, and actual cost head-to-head: **Delegation vs Native vs PHPUnit/PHPStan/historical independent reviews**. Update `issue-49-open-code-review.md` + `check-doc-links.py`.

---

### Phase 6 — Final Consolidation, Quality Gate & Cleanliness
1. **Finalize `evo-feasibility-study.md`** with all 10 required sections (metrics labeled **observed / estimated / unavailable**): (1) Executive summary & `adopt/expand/defer/reject`; (2) Environment/versions/SHAs; (3) Case & 8 criteria; (4) Comparative method & anti-contamination; (5) Execution/commands/failures; (6) Quantitative/qualitative comparison & real costs; (7) Isolation/permissions/gate integrity audit; (8) Limitations/carryover bias/risks; (9) Reproduction/cleanup/reversibility; (10) Strictly necessary next steps pending human approval.
2. **Finalize `issue-49-open-code-review.md`** answering all 6 evaluation directions and 5 risk questions from Issue #49, with explicit adoption recommendation (and isolated read-only advisory blueprint only if justified).
3. **Documentation Maintenance Gate:** Run `python3 scripts/check-doc-links.py` (`exit 0`), verify external URLs/anchors, reconcile [docs/README.md](../../README.md) and `docs/evaluations/ai-workflows/README.md`.
4. **Cleanliness check:** Confirm `/home/lucas/github/paycrypto-me-primitives-php` and `/home/lucas/github/paycrypto-me-for-woocommerce` are clean, worktree has only intended `docs/` files (no untracked skills outside `skills/system/`), `podman ps -a` has zero stray containers, and ask human before deleting `/var/tmp/eval-ai-tools/`.

---

## 4. Cold-Start Resumption Checklist

1. Read [AGENTS.md](../../../AGENTS.md) and this file completely before acting.
2. Check `git -C /home/lucas/github/paycrypto-me-primitives-php-issue-49-ai-workflow status -sb` and `docs/evaluations/ai-workflows/README.md` (after Phase 1) to find the active phase.
3. Confirm protected checkouts (§2.1) are clean and `/var/tmp/eval-ai-tools/ocr-lab/opencodereview-linux-amd64` matches SHA-256 `e8548a703915a0cb71411984a252e500b71c4d6713899fc6356b94043f7aec0b`.
4. Never cross **Gate H1** (no `codex-cli`) or **Gate H2** (no Native `ocr review`) without explicit human approval.
5. Never expose the Phase 4 Sealed Ground-Truth Table to reviewer agents before scoring.
6. Update living docs in `docs/evaluations/ai-workflows/` and run `python3 scripts/check-doc-links.py` at every phase exit.
