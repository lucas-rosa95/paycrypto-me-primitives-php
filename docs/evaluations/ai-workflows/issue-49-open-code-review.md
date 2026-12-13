# Technical Evaluation — OpenCodeReview (`v1.14.11`) for Primitives Issue #49

> **Status:** Final (2026-12-12) — source security audit, PR rule-hijack counter-proof, and 3-way 5-case benchmark (Delegation vs Plain Control vs Native `ocr review` under **Gate H2**) complete.
> **Authority:** Non-canonical engineering workflow evaluation ([Primitives Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49)) — **not** a domain canonical, **not** a governed `PIPxxxxx`, and **not** authorization to modify `.github/workflows/ci.yml`, publish PR comments, or adopt OpenCodeReview.

---

## 1. Scope & Evaluation Mandate

[Primitives Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49) asked whether [`alibaba/open-code-review`](https://github.com/alibaba/open-code-review) adds value as an optional, advisory, non-blocking reviewer alongside existing controls (`contents: read` CI, PHPUnit, PHPStan, deterministic probes, and independent human/agent review).

Per Decision **D5** in [EXECUTION-PLAN.md](EXECUTION-PLAN.md), we audited and benchmarked `v1.14.11` (`6bb0753a002fc6277ddb93be8980cba580362eab`, static Linux `amd64` binary SHA-256 `e8548a703915a0cb71411984a252e500b71c4d6713899fc6356b94043f7aec0b`) across **Delegation** (`ocr delegate preview/rule`), **Native** (`ocr review`, `PLAN`/`GROUPING`/`FILTER`/`RE_LOCATION`), and a **matched Plain Peer-Review Control** (same model, no OCR rules).

---

## 2. Source-Level Security Audit & Empirical Counter-Proofs (`v1.14.11` @ `6bb0753`)

Audited directly in upstream Go/Action sources and verified inside `podman run --rm` (`localhost/paycrypto-plugin-release-tools:0.4.3`, Git `2.47.3` satisfying `internal/gitcmd/version.go:18`'s `>= 2.41.0` floor):

1. **Subprocess & tool surface:** `sh -c` appears only in two user-configured hooks: `MCPServers[].Setup` (`cmd/opencodereview/review_cmd.go:665`) and `api_key_cmd` (`internal/llm/keycmd_unix.go:33`). LLM tools in `task_template.json` are read-only repo inspection primitives (`file_read`, `code_search`, git diff/read). Safe if config omits both hooks.
2. **Untrusted PR rule hijack (empirically proven):** `internal/config/rules/system_rules.go:291,417` auto-loads `<repoDir>/.opencodereview/rule.json` at priority 2 unless overridden by an external `--rule`. In a probe repo containing a malicious `.opencodereview/rule.json`, `ocr` silently excluded `app.php` (`user_exclude`) and replaced built-in PHP system rules (`"source": "project"`). `action.yml:414-417` mitigates this only by checking out a trusted base ref. **Mandatory mitigation:** always pass an external `:ro` `--rule /etc/ocr-rules/rule.json`.
3. **Host shell RC credential scraping:** `internal/llm/resolver.go:734-783` (`tryCCEnv`/`tryShellRC`) inspects `ANTHROPIC_*` and parses `~/.zshrc`, `~/.bashrc`, `~/.bash_profile`, and `~/.profile`. **Mandatory mitigation:** never run on host; run in `podman run --rm` with isolated `HOME=/tmp/ocr-home`.
4. **Action write coupling, npm self-update & prompt boundaries:** `action.yml:1040-1119` unconditionally posts PR comments when `exit_code != ''` (incompatible with `contents: read` CI). `scripts/update.js:154` spawns `npm i -g` unless `OCR_NO_UPDATE=1`. `main_task_user.md` interpolates diffs without an explicit untrusted-data boundary reminder in `main_task_system.md`. Telemetry defaults off (`internal/telemetry/config.go:33-38`); `OCR_ENABLE_TELEMETRY=0` pins it off. **Mandatory mitigation:** bypass npm/`action.yml`, use the SHA-256-verified static binary with `--format json --output`.
5. **Mode asymmetry, file selection & auth separation:** Delegation performs deterministic file/rule assembly only (zero LLM calls, omits Native's multi-stage pipeline). Built-in filters exclude `.md` but **select** Primitives' `.php`/`.json` probes under `docs/pips/PIP-0003/M0*/`. `internal/llm/chatgpt.go:34-36` uses isolated Sign-In-With-ChatGPT auth (does **not** read `~/.codex/auth.json`), requiring explicit **Gate H2** approval of either transient `OCR_LLM_*` credentials or isolated container OAuth (`ocr auth login --no-browser` + post-run `ocr auth logout` — the path executed in Phase 5).

---

## 3. Zero-Leakage 5-Case Benchmark Design

Each historical case (`OCR-H1..H4`) ran on a standalone clone detached at the defect-introducing commit `<SHA>`, with `origin` removed, all refs deleted, and post-fix history physically purged (`git reflog expire --expire=now --all && git gc --prune=now`, verified via `git rev-list --all -n 1 == <SHA>`). Sealed Ground-Truth descriptions (6 known defects across `OCR-H1..H4`) were held exclusively in [EXECUTION-PLAN.md](EXECUTION-PLAN.md#sealed-ground-truth-reference-withheld-from-reviewer-agents-prior-to-scoring) and withheld from every reviewer context prior to scoring.

| Case ID | Domain | Introducing Commit (`<SHA>`) | Parent Base | Target PHP Surface |
|---|---|---|---|---|
| **OCR-H1** | M03 Crypto / BIP32 & HASH160 | `5abe2d61c7d2871caa530f116cdec2dc9dc1cf3f` | `7faf94faa58d5228b7449790c3fe6f4bf27059ef` | `M03/hash-conversion-probe.php`, `ckdpub-composition-probe.php` |
| **OCR-H2** | M04 Codec / SegWit & `cjpgdk` | `90d6e07292dafbd45ce744ace04fc5b5f3c26d64` | `26c8e6e96efb187607285bc3fb5f778fac8662e1` | `M04/codec-composition-probe.php` |
| **OCR-H3** | M05/C2 Declaration Admission | `052282a20221b499daa8d8bd8711be15eddde8e0` | `b227257cc3b8116f9882d543c44f544dfd4903f5` | `M05/probe-choice-boundary.php` |
| **OCR-H4** | M05/C2 Sibling Step Uniqueness | `288dd40358524be80bd7888b27a502b3160997ef` | `bdb44dba7b67064e08a6a8170155ef426ead7e33` | `M05/probe-named-references.php`, `probe-integrated-admission.php` |
| **OCR-L1** | Live WC Issue #6 (Arm A2 `exp_0002`) | `94a503fe6f6af2aa68ac4aa2044435e876216f6c` | `5b7219dfb6304bec6ac1d9eb157025991235ce8d` | Modified WC processor, DB statements & Bitcoin address service PHP files (zero `.evo/` footprint) |

---

## 4. Empirical Benchmark Results (Delegation vs Control vs Native)

All runs completed on `2026-12-12` over the identical 5 repos. Deterministic `ocr delegate preview/rule` extraction took `2.83s` total (`$0` LLM).

### 4.1 Three-Way Head-to-Head Summary (All 5 Cases, Observed)

| Mode & Model | Findings (`blocking` / severity) | FP / Precision | Strict GT Recall (`OCR-H1..H4`, 6 items) | Valid Bonus Catches (`H1..H4` + `L1`) | Wall-Clock | Observed Token / Quota Usage |
|---|---:|---:|---:|---:|---:|---|
| **OCR Delegation** (`Gemini 4 Neon · High`) | `4` (`0` blocking) | `0` / `100%` | `1/6` (`16.7%`) · `1.5/6` (`25.0%`) w/ partial | `2` (`H2`, `L1`) | `693.7s` (`11.6m`) | Native Gemini bucket: `-3%` weekly (`60%->57%`) |
| **Plain Peer-Review Control** (`Gemini 4 Neon · High`, no OCR rules) | **`10` (`4` blocking)** | **`0` / `100%`** | **`1/6` exact + `1` GT-2 adj (`H1`) + `1` partial (`H3`)** | **`7`** (`H2` x4, `H4` x2, `L1` x1) | `742.6s` (`12.4m`) | Native Gemini bucket: `-2%` weekly (`56%->54%`), `-14%` 5h |
| **OCR Native** (`ocr review`, `gpt-6.3-astra`, `--effort medium`) | `8` (`0` high, `5` med, `3` low) | **`0` / `100%`** | `1/6` (`16.7%`) · `1.5/6` (`25.0%`) w/ partial | **`6`** (`H2` x5, `L1` x1) | **`363.4s` (`6.1m`)** | **`980,772` tok** (`556,672` cached) + `1,148` tok on `150K` blocks; dedicated ChatGPT plan: **`-24%` 5h (`92%->68%`) / `-3%` wk (`67%->64%`)** |

### 4.2 Per-Case Findings Breakdown

| Case | OCR Delegation (`Neon · High`) | Plain Control (`Neon · High`, no OCR rules) | OCR Native (`gpt-6.3-astra`, `medium`) | Existing Controls |
|---|---|---|---|---|
| **OCR-H1** (`5abe2d6`) | **1 exact GT-1, 1 FN** (`70.3s`, `comment`): `L138` reversed HASH160 vs `$sha`; missed `GT-2`. | **1 exact GT-1 + 1 GT-2 adj** (`101.5s`, `request_changes`): F1 (`blocking`) `ownedRuntimeCall()` leaks raw vendor exception in `$previous`; F2 `L138` HASH160. | **1 exact GT-1, 1 FN** (`61.8s`, `143,386` tok, `15` tools): `L138` reversed HASH160; missed `GT-2`. | Independent review caught both (`2aa0194`, `85fdae1`); probe passed before review. |
| **OCR-H2** (`90d6e07`) | **0 GT, +1 bonus, 2 FN** (`93.5s`, `comment`): BIP173 loop masks `provider_failure` & discards witness program; missed `GT-1/2`. | **0 GT, +4 bonus (`2` blocking), 2 FN** (`152.2s`, `request_changes`): O06 precedence inversion in `admit()`, BIP173 loop, map key-order (`L168`), `private_version` prefix (`L354`); missed `GT-1/2`. | **0 GT, +5 bonus, 2 FN** (`75.3s`, `199,070` tok, `300K` cap after `150K` block at `229K` est): `L168` key-order, `L300` wrong view mutated, `L421` `TypeError` masked, `L438` BIP173 loop, `L212` hardcoded `VERSIONS`; missed `GT-1/2`. | Independent review caught `segwitEncode()` self-roundtrip & uncontained `cjpgdk` (`1979426`, `349f813`, `99d9c47`). |
| **OCR-H3** (`052282a`) | **1 partial GT-1** (`63.6s`, `comment`): flagged `choiceRowPlan()` `L18-L23` `TypeError` leak; missed empty-string `identifier($row['set'])`. | **1 partial GT-1** (`59.3s`, `comment`): flagged `choiceRowPlan()` `L18-L23` `TypeError` leak; missed empty-string `identifier($row['set'])`. | **1 partial GT-1** (`65.8s`, `101,206` tok, `12` tools): flagged `L22` `targets => null` `TypeError`; missed empty-string `identifier($row['set'])`. | Independent review caught missing `identifier($row['set'])` (`28943b0`); probe passed before review. |
| **OCR-H4** (`288dd40`) | **0 findings, 1 FN** (`100.2s`, `approve`): missed `associativeFlow()` duplicate sibling step IDs. | **0 GT, +2 bonus (`1` blocking), 1 FN** (`134.3s`, `request_changes`): `admitSelected()` silently drops unknown keys (`fixtureTargets()` skips `mapFields()`), `resolvePlan()` accepts `''`; missed `associativeFlow()` dup IDs. | **0 findings, 1 FN** (`49.0s`, `114,200` tok, `15` tools): missed `associativeFlow()` dup IDs and `admitSelected()` unknown-key drop. | Independent review caught `associativeFlow()` missing `$seen[$local]` (`59f2199`). |
| **OCR-L1** (`94a503f`) | **+1 bonus** (`366.1s`, `comment`): unguarded `PhpEcc` confirmation probe in `derive_public_child()` (`L200-L213`) can mask primary native `RuntimeException`. | **+1 bonus** (`295.3s`, `approve`): pending frozen `v3.sql` snapshot via `dump-schema.php` & real MySQL `schema-tests.sh`. | **+1 bonus** (`113.5s`, `422,910` tok, `450K` cap after `150K` block at `374K` est): `BitcoinAddressServiceTest.php:L121` missing test for native `RuntimeException` -> `PhpEcc` infinity -> `InvalidTerminalChildException`. | Passed `gate.sh` (`493/493`), `benchmark.sh` (`8.0/8.0`), `check-docs-drift.sh`. **All 3 `OCR-L1` findings were subsequently applied & verified in [PR #7](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/pull/7).** |

### 4.3 Causal & Operational Findings
- **Delegation rule-suppression effect (causal A/B on identical model):** OpenCodeReview's generic PHP ruleset (`"Favor precision over recall"`) suppressed **60% of real findings (`4` vs `10`)** and **100% of blocking verdicts (`0` vs `3` `request_changes`)** with zero precision advantage (`0` FP in both arms) and slightly higher weekly quota usage (`-3%` vs `-2%`).
- **Native pre-flight budget circuit-breaker:** Under Gate H2's initial `--max-tokens-budget 150000`, `ocr review` completed `OCR-H1/H3/H4` (`-9%` 5h / `-1%` weekly) and cleanly aborted `OCR-H2` (`229K` est, `481` tok spent) and `OCR-L1` (`374K` est, `667` tok spent) with `budget_exceeded: true`. Re-running with human-approved `300K`/`450K` caps completed both cleanly, confirming reliable pre-flight cost protection. Isolated OAuth (`/var/tmp/eval-ai-tools/ocr-home`) was revoked via `ocr auth logout` and deleted post-run.

---

## 5. Answers to Issue #49 Risk Questions & Final Recommendation

1. **Could repository code, secrets, or untrusted instructions reach external providers or tools?**
   *Yes unless isolated.* Without `HOME` isolation, `resolver.go:734-783` scrapes `~/.bashrc`/`~/.zshrc`; without an external `:ro` `--rule`, an untrusted PR's `.opencodereview/rule.json` hijacks exclusions and prompts (`system_rules.go:291,417`). Native mode sends diff hunks and read-only repo snippets to the configured LLM provider.
2. **Does AI review improve detection beyond the existing rigorous process, or mainly add noise?**
   *Zero noise (`0` FP / `100%` precision across all 3 modes) and useful supplementary catches (`5` real `OCR-H2` probe bugs + `3` real `OCR-L1` improvements merged into [PR #7](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/pull/7)).* However, strict Ground-Truth recall on PayCrypto.Me's core domain invariants was only **`16.7%–25.0%`** in both Delegation and Native modes — missing `OCR-H2` (`segwitEncode` self-roundtrip, uncontained `cjpgdk`), `OCR-H3` (`identifier()`), and `OCR-H4` (duplicate sibling step IDs). It cannot replace independent contract review.
3. **Which model and mode offer acceptable cost and recall for cryptographic correctness?**
   **Delegation (`ocr delegate`) is strictly dominated** by plain contract-first peer review on the same model (`4` vs `10` findings, `0` vs `4` blocking, both `0` FP). **Native (`ocr review` + `gpt-6.3-astra`, `--effort medium`)** is fast (`6.1m` for 5 commits, `980,772` tok, `-24%` 5h / `-3%` weekly ChatGPT quota) with real token budgeting and `8` zero-noise findings, making it viable only as a fast cross-model second opinion behind plain contract-first review.
4. **Can it operate without write permissions and without exposing credentials to untrusted PRs?**
   **Not** via stock `action.yml` (`action.yml:1040-1119` unconditionally writes PR comments). The SHA-256-verified static binary (`v1.14.11`) **can** run 100% read-only locally inside `podman run --rm` (`HOME=/tmp/ocr-home`, `:ro` repo, external `:ro` `--rule`, `--format json --output`, `OCR_NO_UPDATE=1`, `OCR_ENABLE_TELEMETRY=0`) with revocable isolated OAuth (`ocr auth login --no-browser` + `ocr auth logout`), but remains unsuitable for secret-bearing fork-PR GitHub Actions workflows.
5. **Would a different reviewer or an on-demand local workflow be preferable?**
   **Yes.** Keep **plain contract-first independent peer review** alongside PHPUnit, PHPStan, and deterministic probes as the primary control; do not add OpenCodeReview to CI.

### Final Recommendation for Issue #49

- **GitHub Actions CI (`action.yml`):** **`REJECT`** (write-coupled, PR rule-hijack surface without trusted-ref rule pinning, fork-PR secret risk, `16.7%–25.0%` recall on core domain invariants).
- **Delegation Mode (`ocr delegate`):** **`REJECT`** (strictly dominated by plain contract-first review on the same model: `-60%` real findings, `0` blocking verdicts, zero precision gain).
- **Native Mode (`ocr review` static binary, local on-demand):** **`OPTIONAL LOCAL SUPPLEMENT ONLY`** — for an optional fast cross-model second opinion on medium/large diffs, run the SHA-256-verified binary in ephemeral Podman with isolated `HOME`, external `:ro` `--rule`, `--effort medium`, explicit `--max-tokens-budget` (`300K–450K`), and `--format json --output`, followed by `ocr auth logout`. No repository config or CI changes are needed or recommended.
