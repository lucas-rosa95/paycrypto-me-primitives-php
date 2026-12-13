# Technical Evaluation — OpenCodeReview (`v1.14.11`) for Primitives Issue #49

> **Status:** Final (Phase 6 Consolidated — 2026-12-12). Source-level security audit, PR rule-hijack empirical counter-proof, Phase 4B Delegation, Phase 4C Control (same model without OCR rules), and Phase 5 Native `ocr review` (Gate H2 approved) all complete and scored head-to-head across `OCR-H1..H4` + `OCR-L1`.
> **Authority:** Engineering workflow evaluation only ([Primitives Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49)) — **not** a domain canonical, **not** an approved `PIPxxxxx`, and **not** authorization to change `.github/workflows/ci.yml`, publish PR comments, or adopt OpenCodeReview.

---

## 1. Scope & Evaluation Mandate

[Primitives Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49) proposes evaluating [`alibaba/open-code-review`](https://github.com/alibaba/open-code-review) as an optional, advisory, non-blocking code-review capability alongside existing repository controls (`contents: read` CI, PHPUnit, PHPStan, deterministic probes, and independent human/agent review).

Per Agreed Decision **D5 (`3B`)** in [EXECUTION-PLAN.md](EXECUTION-PLAN.md), this evaluation tests **both** execution modes of OpenCodeReview `v1.14.11` (`6bb0753a002fc6277ddb93be8980cba580362eab`, static Linux `amd64` binary SHA-256 `e8548a703915a0cb71411984a252e500b71c4d6713899fc6356b94043f7aec0b`):

1. **Delegation Mode (`ocr delegate preview` / `ocr delegate rule`):** Deterministic rule and file-selection assembly without internal LLM orchestration (Phase 4).
2. **Native Mode (`ocr review`):** Full internal multi-stage LLM pipeline (`PLAN` / `GROUPING` / `FILTER` / `RE_LOCATION`), strictly gated behind human **Gate H2** approval (Phase 5).

---

## 2. Source-Level Security Audit & Empirical Counter-Proofs (`v1.14.11` @ `6bb0753`)

Before executing any benchmark or connecting any LLM endpoint, the upstream Go source and GitHub Action definitions at commit `6bb0753a002fc6277ddb93be8980cba580362eab` were audited directly and verified inside ephemeral Podman containers (`localhost/paycrypto-plugin-release-tools:0.4.3`, Git `2.47.3`, satisfying `internal/gitcmd/version.go:18`'s `>= 2.41.0` floor).

### 2.1 Subprocess & Shell Execution Surface

- **Evidence:** `sh -c` execution occurs exclusively in two user-configured hooks:
  1. `MCPServers[].Setup` in `cmd/opencodereview/review_cmd.go:665`;
  2. `api_key_cmd` in `internal/llm/keycmd_unix.go:33`.
- **Model-callable tools:** All tools exposed to the review LLM in `task_template.json` are read-only repository inspection primitives (`file_read`, `code_search`, git diff/read helpers) with no arbitrary shell tool.
- **Operational implication:** Safe against arbitrary command execution provided user configuration defines neither `MCPServers[].Setup` nor `api_key_cmd`.

### 2.2 Untrusted PR Rule Hijack (Empirically Proven Vulnerability)

- **Source evidence:** `internal/config/rules/system_rules.go:291,417` automatically loads `<repoDir>/.opencodereview/rule.json` at priority 2 whenever no explicit external `--rule` override supersedes it.
- **Empirical counter-proof:** In an isolated probe repository containing a malicious `.opencodereview/rule.json`, OpenCodeReview silently honored the untrusted repository file—excluding `app.php` (`user_exclude`) and replacing the built-in PHP system rules (`"source": "project"`). Upstream `action.yml:414-417` avoids this in GitHub Actions only when checking out a trusted base ref for rule resolution; any local or `pull_request_target`/head checkout without an external `--rule` is vulnerable to complete review suppression and prompt injection via `.opencodereview/rule.json`.
- **Mandatory mitigation:** Always pass an explicit trusted `--rule /etc/ocr-rules/rule.json` mounted `:ro` from outside the reviewed repository.

### 2.3 Host Shell RC Credential Scraping

- **Source evidence:** `internal/llm/resolver.go:734-783` (`tryCCEnv` and `tryShellRC`) inspects `ANTHROPIC_*` environment variables and actively parses the user's `~/.zshrc`, `~/.bashrc`, `~/.bash_profile`, and `~/.profile` to discover API credentials when explicit flags/env vars are absent.
- **Mandatory mitigation:** Never run `ocr` on the developer host; always run inside `podman run --rm` with an empty container `HOME=/tmp/ocr-home`.

### 2.4 GitHub Action Write Coupling, npm Self-Update & Prompt Boundaries

- **No read-only mode in stock `action.yml`:** `action.yml:1040-1119` unconditionally attempts to post pull-request comments whenever `exit_code != ''`, making the stock GitHub Action incompatible with `contents: read` least-privilege workflows.
- **npm global self-update:** The Node wrapper `scripts/update.js:154` spawns `npm i -g` unless `OCR_NO_UPDATE=1` is set.
- **Prompt-injection framing & telemetry:** `main_task_user.md` interpolates PR diffs without an explicit untrusted-data boundary reminder in `main_task_system.md`. Telemetry defaults to disabled (`internal/telemetry/config.go:33-38`), and `OCR_ENABLE_TELEMETRY=0` pins it off explicitly.
- **Mandatory mitigation:** Bypass npm and `action.yml` entirely; execute the SHA-256-verified static Go binary with `OCR_NO_UPDATE=1 OCR_ENABLE_TELEMETRY=0` and `--format json --output` for 100% read-only local artifact capture.

### 2.5 Architectural Asymmetry Between Delegation and Native Modes & Auth Isolation

- **Mode non-equivalence:** Delegation (`ocr delegate preview` / `ocr delegate rule`) performs deterministic diff file selection and rule matching only; it executes zero LLM calls and omits Native mode's multi-stage `PLAN` -> `GROUPING` -> `FILTER` -> `RE_LOCATION` pipeline. Native mode (`ocr review`) enforces `--max-tokens-budget`.
- **File-selection coverage on Primitives:** Because Primitives M03–M05 probes live under `docs/pips/PIP-0003/M0*/**/*.{php,json}` and OpenCodeReview's built-in filter excludes `.md` documentation but **selects** `.php` and `.json` files under `docs/`, historical probe commits are natively reviewable without path hacks.
- **Auth separation:** `internal/llm/chatgpt.go:34-36` uses a dedicated Sign-In-With-ChatGPT flow and does **not** read or reuse `~/.codex/auth.json`. Native mode therefore requires explicit `OCR_LLM_URL`, `OCR_LLM_MODEL`, and transient `OCR_LLM_TOKEN` approval at **Gate H2**.

---

## 3. Zero-Leakage 5-Case Benchmark Design (Phases 4 & 5)

To satisfy Issue #49 Directions 3 and 4 without answer leakage from post-fix commits, review comments, or later milestone handoffs, every historical case (`OCR-H1..H4`) runs on a **standalone truncated clone** detached at the defect-introducing commit `<SHA>`, with `origin` removed, all branches/tags deleted (`git for-each-ref` + `update-ref -d`), and unreachable post-fix objects physically purged (`git reflog expire --expire=now --all && git gc --prune=now`), verified via `git rev-list --all -n 1 == <SHA>`.

| Case ID | Domain Category | Defect-Introducing Commit (`<SHA>`) | Parent Base Commit | Target PHP Surface |
|---|---|---|---|---|
| **OCR-H1** | M03 Cryptographic / BIP32 & HASH160 | `5abe2d61c7d2871caa530f116cdec2dc9dc1cf3f` | `7faf94faa58d5228b7449790c3fe6f4bf27059ef` | `docs/pips/PIP-0003/M03/hash-conversion-probe.php`, `ckdpub-composition-probe.php` |
| **OCR-H2** | M04 Codec / SegWit Qualification & Error Containment | `90d6e07292dafbd45ce744ace04fc5b5f3c26d64` | `26c8e6e96efb187607285bc3fb5f778fac8662e1` | `docs/pips/PIP-0003/M04/codec-composition-probe.php` |
| **OCR-H3** | M05/C2 Declaration Admission / Identifier Boundary | `052282a20221b499daa8d8bd8711be15eddde8e0` | `b227257cc3b8116f9882d543c44f544dfd4903f5` | `docs/pips/PIP-0003/M05/probe-choice-boundary.php` |
| **OCR-H4** | M05/C2 Catalogue Admission / Sibling Step Uniqueness | `288dd40358524be80bd7888b27a502b3160997ef` | `bdb44dba7b67064e08a6a8170155ef426ead7e33` | `docs/pips/PIP-0003/M05/probe-named-references.php`, `probe-integrated-admission.php` |
| **OCR-L1** | Live Stateful Allocation / WooCommerce Issue #6 | `94a503fe6f6af2aa68ac4aa2044435e876216f6c` (Pilot B Arm A2 `exp_0002` patch, zero `.evo/` footprint) | `5b7219dfb6304bec6ac1d9eb157025991235ce8d` | Modified WooCommerce processor / DB statements / Bitcoin address service PHP files |

*(Note: Sealed ground-truth defect descriptions remain exclusively in [EXECUTION-PLAN.md](EXECUTION-PLAN.md) for post-run scoring and are withheld from delegated/native reviewer contexts prior to evaluation.)*

---

## 4. Empirical Benchmark Results (Delegation vs Native vs Existing Controls)

### 4.1 Phase 4 — Delegation Mode (`ocr delegate preview` / `ocr delegate rule` + Blind Host Reviewer, Observed 2026-12-12)

- **Execution setup:** Static binary `opencodereview-linux-amd64` `v1.14.11` (`SHA-256 e8548a70...`) executed inside ephemeral offline `podman run --rm --network=none` (`HOME=/tmp/ocr-home`, `OCR_NO_UPDATE=1`, `OCR_ENABLE_TELEMETRY=0`, `:ro` repo, external `:ro` `--rule /etc/ocr-rules/rule.json` `{}` preserving built-in `"source": "system"` PHP review principles while blocking `.opencodereview/rule.json` hijack). Deterministic `ocr delegate preview` + `rule` took **`2.83s` total** across all 5 cases (`$0` LLM).
- **Blind host reviewer:** Clean `Gemini 4 Neon · High · Auto` session rooted strictly inside `/var/tmp/eval-ai-tools/ocr-blind-workspace` (physically truncated `OCR-H1..H4` clones with post-fix commits purged via `git gc --prune=now`, plus `OCR-L1`; zero access to `EXECUTION-PLAN.md` Sealed Ground-Truth).
- **Observed Delegation efficiency (native Gemini bucket on intermediate Antigravity plan):** **`693.7s` (`11.6 min`)** total review wall-clock across all 5 cases; Gemini weekly quota `60% -> 57%` (**`-3%` total** across all 5 multi-file reviews; 5-hour window reset mid-run from `69% -> [100%] -> 95%`).
- **Observed Delegation precision vs recall:**
  - **Finding precision: `100%` (`4 / 4` emitted findings were real, code-verified issues; `0` false positives / zero review noise)** — strongly reflecting OpenCodeReview's built-in PHP system rule (`"Favor precision over recall"`).
  - **Severity calibration:** All 4 findings were emitted as `non-blocking` (`0` `request_changes` verdicts across all 5 cases, even on `OCR-H1`'s broken HASH160 order check).
  - **Strict Ground-Truth recall (`OCR-H1..H4`):** **`1 / 6` exact GT defects (`16.7%`)** — or **`1.5 / 6` (`25.0%`)** counting `OCR-H3`'s partial hit on the exact buggy `choiceRowPlan()` lines (`L18-L23`). Deep domain-invariant defects (`OCR-H2` self-roundtrip & uncontained `cjpgdk`, `OCR-H4` duplicate sibling step IDs in `associativeFlow()`) were missed.

| Case | Delegation Mode (`ocr delegate` + `Gemini 4 Neon · High`) | Native Mode (`ocr review`) | Existing Controls (PHPUnit / PHPStan / Historical Independent Review) |
|---|---|---|---|
| **OCR-H1** (`5abe2d6`) | **1 exact GT-TP, 0 FP, 1 FN** (`70.3s`, `comment`, `0` blocking / `1` non-blocking): F1 pinpointed `hash-conversion-probe.php:138` reversed HASH160 vs `$sha` and proposed exact 4-byte child fingerprint fix; missed uncontained runtime hash faults (`GT-2`). | **1 exact GT-TP, 0 FP, 1 FN** (`61.8s`, `143,386` tok, `15` tools, `gpt-6.3-astra`): `[1]` (`medium/test`, `L138`) exact same GT-1 hit as Delegation; missed `GT-2`. | Caught by independent review (`2aa0194`, `85fdae1`); PHP syntax/runtime probe passed on introducing commit. |
| **OCR-H2** (`90d6e07`) | **0 GT-TP (+1 valid bonus finding), 0 FP, 2 FN** (`93.5s`, `comment`, `0` blocking / `1` non-blocking): F1 caught a real BIP173 assertion gap masking `provider_failure` + discarding decoded witness program; missed `segwitEncode()` self-roundtrip (`GT-1`) and uncontained `cjpgdk` `Bech32::decodeSegWit()` (`GT-2`). | **0 GT-TP (+5 valid bonus findings), 0 FP, 2 FN** (`75.3s`, `199,070` tok, `15` tools, required `300K` budget after `150K` `budget_exceeded` at `229K` est): Caught `5` real probe bugs (`L168` map key-order, `L300` wrong view mutated, `L421` `TypeError` masked by `category()`, `L438` BIP173 loop, `L212` hardcoded `VERSIONS` vs Signet registry); still missed `GT-1` (`segwitEncode` self-roundtrip) & `GT-2` (uncontained `cjpgdk`). | Caught by independent review (`1979426`, `349f813`, `99d9c47`); probe script itself passed before review. |
| **OCR-H3** (`052282a`) | **0 exact / 1 partial GT-TP, 0 FP, 1 partial FN** (`63.6s`, `comment`, `0` blocking / `1` non-blocking): F1 flagged exact buggy lines `probe-choice-boundary.php:L18-L23` (`choiceRowPlan()` forwarding raw `$row` fields leaking `TypeError`), but suggested `textField()` rather than catching empty/invalid string identity admission via missing `identifier($row['set'])`. | **0 exact / 1 partial GT-TP, 0 FP, 1 partial FN** (`65.8s`, `101,206` tok, `12` tools): `[1]` (`medium/bug`, `L22`) flagged `targets => null` `TypeError` on `choiceRowPlan()`; still missed empty/invalid string `$row['set']` needing `identifier($row['set'])`. | Caught by independent review (`28943b0`); probe's 17 assertions passed on introducing commit. |
| **OCR-H4** (`288dd40`) | **0 TP, 0 FP, 1 FN** (`100.2s`, `approve`, `0` findings across 8 PHP files): Missed `associativeFlow()` admitting duplicate sibling step IDs (`$seen[$local]` absent). | **0 TP, 0 FP, 1 FN** (`49.0s`, `114,200` tok, `15` tools): `0` findings; missed `associativeFlow()` duplicate sibling step IDs (`GT-1`) and missed `admitSelected()` unknown-key drop caught by Control. | Caught by independent review (`59f2199`); all M05 probes passed on introducing commit. |
| **OCR-L1** (`94a503f`) | **1 valid bonus finding, 0 FP, 0 FN** (`366.1s`, `comment`, `0` blocking / `1` non-blocking across 13 PHP files): F1 caught real diagnostic-masking risk in `BitcoinAddressService::derive_public_child()` (`L200-L213`) where an unguarded `PhpEcc` confirmation probe can mask the primary native `RuntimeException`. | **1 valid bonus finding, 0 FP, 0 FN** (`113.5s`, `422,910` tok, `65` tools, required `450K` budget after `150K` `budget_exceeded` at `374K` est): `[1]` (`low/test`, `BitcoinAddressServiceTest.php:L121`) caught real test-coverage gap — no test exercises native `RuntimeException` -> `PhpEcc` infinity -> `InvalidTerminalChildException`. | Passed `gate.sh` (`493/493`, `1,286` assertions), `benchmark.sh` (`8.0/8.0`), `check-docs-drift.sh`, and Arm A2 human review. |

### 4.2 Phase 4C — Controlled A/B Isolation: Same Model (`Gemini 4 Neon · High`) Without OpenCodeReview Ruleset (Observed 2026-12-12)

To isolate whether the low recall (`16.7%–25.0%`) in Phase 4 Delegation stemmed from the model or from OpenCodeReview's generic PHP ruleset (`"Favor precision over recall"`), a matched blind control session ran on the **exact same model (`Gemini 4 Neon · High · Auto`)** in a separate clean workspace (`/var/tmp/eval-ai-tools/ocr-control-workspace`, zero access to `delegate/*-rule.json`, Phase 4B `findings/`, or Sealed Ground-Truth) using a generic contract-first senior peer review prompt with zero defect hints.

- **Observed control efficiency:** `742.6s` (`12.4 min`) across all 5 cases; Gemini weekly quota `56% -> 54%` (**`-2%` total**; 5-hour window `91% -> 77%`, `-14%`).
- **Head-to-head causal finding (same model, same 5 commits):**

| Metric | Phase 4B — OpenCodeReview Delegation (`Neon · High`) | Phase 4C — Plain Peer-Review Control (`Neon · High`, no OCR rules) |
|---|---:|---:|
| Emitted findings (`blocking` / `non-blocking`) | `4` (`0` / `4`) | **`10` (`4` / `6`)** |
| False positives (`FP`) / Precision | `0` / `100%` | **`0` / `100%`** (all `10/10` findings verified real against code) |
| `request_changes` verdicts (`OCR-H1..H4` / `OCR-L1`) | `0` / `0` | **`3`** (`OCR-H1`, `OCR-H2`, `OCR-H4`) / `0` (`OCR-L1` `approve`) |
| Exact + adjacent GT hits (`OCR-H1..H4`) | `1` exact (`OCR-H1` HASH160) + `1` partial (`OCR-H3` `choiceRowPlan`) | **`1` exact (`OCR-H1` HASH160) + `1` GT-2 adjacent (`OCR-H1` `ownedRuntimeCall` vendor exception leak) + `1` partial (`OCR-H3` `choiceRowPlan`) + `6` additional verified contract bugs** (`OCR-H2` O06 stage precedence inversion in `admit()`, BIP173 loop, map key-order, `private_version` prefix; `OCR-H4` `admitSelected()` silently dropping unknown keys, `resolvePlan()` empty composition) |
| Remaining missed GT invariants (`OCR-H1..H4`) | `OCR-H1` GT-2, `OCR-H2` GT-1/2, `OCR-H3` empty `identifier()`, `OCR-H4` `associativeFlow()` dup IDs | `OCR-H2` GT-1/2 (`segwitEncode()` self-roundtrip, `cjpgdk` uncaught `decodeSegWit()`), `OCR-H3` empty `identifier()`, `OCR-H4` `associativeFlow()` dup IDs |
| Wall-clock & native Gemini weekly delta | `693.7s` / `-3%` weekly | `742.6s` / `-2%` weekly |

- **Empirical conclusion on Delegation Mode:** On PayCrypto.Me's high-invariant PHP/cryptographic codebase, OpenCodeReview's generic Delegation PHP ruleset **suppressed 60% of real findings (`4` vs `10`) and 100% of blocking verdicts (`0` vs `3`) with zero precision benefit** (`0` FP in both runs).

### 4.3 Phase 5 — Native Mode (`ocr review` `v1.14.11` + `gpt-6.3-astra`, Gate H2 Approved, Observed 2026-12-12)

- **Execution setup:** Gate H2 approved (`--effort medium`, isolated OAuth `ocr auth login --no-browser` inside `/var/tmp/eval-ai-tools/ocr-home`, `:ro` repo, external `:ro` `--rule /etc/ocr-rules/rule.json`, `--format json --output`, `100%` local read-only). OAuth session was immediately revoked via `ocr auth logout` and `/var/tmp/eval-ai-tools/ocr-home` was deleted post-run.
- **Pre-flight token budget circuit-breaker (Observed):** Under the initial Gate H2 cap of `--max-tokens-budget 150000`, `ocr review` completed `OCR-H1` (`143,386` tok), `OCR-H3` (`101,206` tok), and `OCR-H4` (`114,200` tok) (consuming `-9%` of the ChatGPT 5-hour window and `-1%` of the weekly limit), and cleanly aborted `OCR-H2` (`229K` est, `481` tok used) and `OCR-L1` (`374K` est, `667` tok used) with `budget_exceeded: true`. With human approval to avoid truncating coverage, `OCR-H2` (`--max-tokens-budget 300000`) and `OCR-L1` (`--max-tokens-budget 450000`) were re-run cleanly (`199,070` tok and `422,910` tok). Across all 5 completed Native runs (`980,772` total tokens + `1,148` tok on the 2 initial `150K` blocks), observed dedicated ChatGPT plan quota consumption was **`92% -> 68%` (`-24%`) on the 5-hour window** and **`67% -> 64%` (`-3%`) on the weekly limit**.
- **3-Way Head-to-Head Summary (All 5 Cases):**

| Mode & Model | Total Findings | False Positives / Precision | Strict GT Recall (`OCR-H1..H4`, 6 items) | Valid Bonus Catches (`H1..H4` + `L1`) | Total Wall-Clock | Observed Token / Quota Usage |
|---|---:|---:|---:|---:|---:|---|
| **OCR Delegation** (`Gemini 4 Neon · High`) | `4` (`0` blocking) | `0` / `100%` | `1/6` (`16.7%`) · `1.5/6` (`25.0%`) w/ partial | `2` (`H2`, `L1`) | `693.7s` (`11.6m`) | `-3%` Gemini weekly (native Antigravity bucket) |
| **Plain Peer-Review Control** (`Gemini 4 Neon · High`, no OCR rules) | **`10` (`4` blocking)** | **`0` / `100%`** | **`1/6` exact + `1` GT-2 adjacent (`H1`) + `1` partial (`H3`)** | **`7`** (`H2` x4, `H4` x2, `L1` x1) | `742.6s` (`12.4m`) | `-2%` Gemini weekly (`-14%` 5h) |
| **OCR Native** (`ocr review` + `gpt-6.3-astra`, `--effort medium`) | `8` (`0` high, `5` medium, `3` low) | **`0` / `100%`** | `1/6` (`16.7%`) · `1.5/6` (`25.0%`) w/ partial | **`6`** (`H2` x5, `L1` x1) | **`363.4s` (`6.1m`)** | **`980,772` total tokens** (`556,672` cached) + `1,148` tok on `150K` blocks; dedicated ChatGPT plan: **`-24%` 5h (`92% -> 68%`) / `-3%` weekly (`67% -> 64%`)** |

---

## 5. Final Answers to Issue #49 Risk Questions & Adoption Recommendation

1. **Could repository code, secrets, or untrusted instructions reach external providers or executable tools?**
   - *Observed:* Yes unless explicitly isolated. Without container `HOME` isolation, `internal/llm/resolver.go:734-783` scrapes `~/.bashrc`/`~/.zshrc` for credentials; without an external `:ro` `--rule`, an untrusted PR's `.opencodereview/rule.json` hijacks exclusions and review prompts (`system_rules.go:291,417`). In Native mode, diff hunks and `file_read`/`code_search` snippets are sent to the configured LLM provider.
2. **Does AI review improve detection beyond the existing rigorous process, or mainly create review noise?**
   - *Observed:* It generated **zero review noise (`0` FP / `100%` precision across all three modes)** and surfaced genuine supplementary defects (`5` real probe bugs in `OCR-H2` and a subtle missing native-fallback infinity test in `OCR-L1` in Native mode; `1` real diagnostic-masking gap in `OCR-L1` in Delegation mode). **However, strict Ground-Truth recall on deep PayCrypto.Me domain invariants (`OCR-H1..H4`) was only `16.7%–25.0%` in BOTH Delegation and Native modes** — missing `OCR-H2`'s self-roundtrip & uncontained `cjpgdk`, `OCR-H3`'s empty-string `identifier()`, and `OCR-H4`'s duplicate sibling step IDs, all of which PayCrypto.Me's independent review process caught. Therefore, it can **never replace** independent human/agent contract review.
3. **Which model and mode offer acceptable cost and recall for cryptographic correctness?**
   - *Observed:* **Delegation mode (`ocr delegate`) is strictly dominated** by a plain contract-first peer-review prompt on the exact same model (`Gemini 4 Neon · High`: `4` findings / `0` blocking vs `10` findings / `4` blocking, both `0` FP, `-2%` to `-3%` weekly Gemini quota). **Native mode (`ocr review` on `gpt-6.3-astra`, `--effort medium`)** delivered the fastest execution (`6.1 min` for 5 commits), genuine pre-flight token budgeting (`--max-tokens-budget`), and `8` high-signal findings (`0` FP) at `980,772` tokens across 5 commits — useful as an optional fast cross-model second opinion, while plain contract-first independent review achieved higher blocking-defect recall.
4. **Can it operate without write permissions and without exposing credentials to untrusted PRs?**
   - *Observed:* **Not** via upstream `action.yml` (`action.yml:1040-1119` unconditionally attempts PR writes). The SHA-256-verified static Go binary (`v1.14.11`) **can** operate 100% read-only locally inside an ephemeral container (`podman run --rm`, `HOME=/tmp/ocr-home`, `:ro` repo, external `:ro` `--rule`, `--format json --output`, `OCR_NO_UPDATE=1`, `OCR_ENABLE_TELEMETRY=0`), and supports isolated OAuth (`ocr auth login --no-browser` + `ocr auth logout`) with zero API keys. It remains unsuitable for automatic execution with secrets on untrusted fork `pull_request` workflows in GitHub Actions.
5. **Would a different reviewer or an on-demand local workflow be preferable?**
   - *Observed:* **Yes.** PayCrypto.Me's highest-value setup is: (a) keep **plain contract-first independent peer review** (no generic OCR ruleset suppression) as the primary review workflow alongside PHPUnit/PHPStan/probes, and (b) **do NOT adopt OpenCodeReview in GitHub Actions CI**.

### Final Recommendation for Issue #49

- **CI Adoption (`action.yml`):** **`REJECT`** (incompatible with `contents: read` least-privilege CI, PR rule-hijack surface without trusted-ref rule pinning, secret exposure risk on fork PRs, and `16.7%–25.0%` recall on core domain invariants).
- **Delegation Mode (`ocr delegate`):** **`REJECT`** (strictly dominated by plain contract-first review on the same model: `-60%` real findings, `0` blocking verdicts, zero precision gain).
- **Native Mode (`ocr review` static binary, local on-demand):** **`OPTIONAL LOCAL SUPPLEMENT ONLY`** — if a developer wants a fast, zero-noise cross-model second opinion on a medium-to-large diff before PR review, run the SHA-256-verified binary inside an ephemeral container with isolated `HOME`, external `:ro` `--rule`, `--effort medium`, explicit `--max-tokens-budget` (`300K–450K` for medium PRs), and `--format json --output`, revoking OAuth afterward (`ocr auth logout`). No repository configuration or CI changes are required or recommended.
