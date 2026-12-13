# Executed Protocol & Reproducibility Record — OpenCodeReview (Issue #49) & `evo` Study

> **Status:** Complete (All 6 Phases Finished — 2026-12-12; **Gate H1** and **Gate H2** Approved). Retained as the authoritative methodological and reproducibility blueprint for [issue-49-open-code-review.md](issue-49-open-code-review.md) and [evo-feasibility-study.md](evo-feasibility-study.md).
> **Authority:** Engineering workflow evaluation record only — **not** a domain canonical, **not** a governed `PIPxxxxx`, and **not** authorization to modify CI, publish GitHub comments, merge, or adopt external tooling.

---

## 1. Scope, Fixed Decisions & Hard Invariants

**Two tracks evaluated in one isolated Primitives worktree (`work/issue-49-ai-workflow-eval`, branched from `a7ef662` during execution and rebased onto `main@f88bf1b` for [PR #51](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/51)):**
1. **Demand A ([Primitives Issue #49](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/49)):** Source security audit and empirical evaluation of [`alibaba/open-code-review`](https://github.com/alibaba/open-code-review) (`v1.14.11`) in **Delegation** and **Native** modes against a matched plain peer-review control.
2. **Demand B (`evo` Feasibility Study):** Controlled A/B pilot (**Baseline without `evo`** vs **With `evo`**) of [`evo-hq/evo`](https://github.com/evo-hq/evo) (`v0.8.0`) on open [`paycrypto-me/paycrypto-me-for-woocommerce#6`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6), yielding the 10-section report in [evo-feasibility-study.md](evo-feasibility-study.md). Adjacent packages (GEPA, EvoSkill/SkillClaw, EverOS/MemSkill, `verifiers`) were strictly excluded.

### Fixed Decisions
- **D1 (Pilot B case):** Open [`paycrypto-me-for-woocommerce#6`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6) at `main@5b7219dfb6304bec6ac1d9eb157025991235ce8d`.
- **D2 (Prompt & order):** Verbatim Issue #6 statement (persistence design left open) in Stage A; order **Arm 1 (Baseline) -> Arm 2 (`evo`)**, with human review at Stage B.
- **D3 (Human pilot):** Project owner served as human pilot engineer; Stage A isolated autonomous capability, while Arm 2 Stage B was tagged **confounded (non-causal)** due to Arm 1 carryover.
- **D4 (Living docs):** English evaluation docs ([AGENTS.md](../../../AGENTS.md)) versioned under `docs/evaluations/ai-workflows/` and indexed in [docs/README.md](../../README.md).
- **D5 (OCR depth):** Evaluated both Delegation and Native (`ocr review`) modes plus a matched no-OCR control; Native mode gated behind **Gate H2**.
- **D6 (Gate-first):** Zero `codex-cli` calls prior to **Gate H1** approval of the external `:ro` Issue #6 oracle, isolated `CODEX_HOME`, and per-arm caps.

### Hard Invariants
1. **Zero host installs:** Run PHP, PHPUnit, `ocr`, and `evo` exclusively in ephemeral `podman run --rm` containers; keep temporary clones and logs under `/var/tmp/eval-ai-tools/`.
2. **Protected checkouts & configs:** Never mutate primary checkouts (`paycrypto-me-primitives-php`, `paycrypto-me-for-woocommerce`), `main`, `.github/workflows/ci.yml`, host `~/.codex/`, or `~/.evo/`. Copy only `~/.codex/auth.json` into isolated `/var/tmp/eval-ai-tools/codex-home-<arm>` directories with identical minimal `config.toml`.
3. **Kill-switches:**
   - `evo`: `EVO_TELEMETRY=0 DO_NOT_TRACK=1 EVO_SKIP_VERSION_CHECK=1`, `--no-trust-hooks`.
   - `ocr`: SHA-256-verified static binary, `OCR_NO_UPDATE=1 OCR_ENABLE_TELEMETRY=0`, isolated container `HOME=/tmp/ocr-home`, external `:ro` `--rule <path>`.
4. **Immutable external oracle:** Acceptance/scoring scripts live outside every agent worktree (`/var/tmp/eval-ai-tools/external-gate-issue6/`) and mount `:ro` during evaluation.
5. **Zero benchmark leakage:** Historical OCR cases (`OCR-H1..H4`) run on physically truncated clones detached at the defect-introducing commit (post-fix history pruned). Reviewer agents never see the Sealed Ground-Truth Table prior to scoring.
6. **Doc & skill hygiene:** Keep non-versioned skills inside `skills/system/`, avoid linking to ephemeral paths or `skills/system/`, and pass `python3 scripts/check-doc-links.py`.

---

## 2. Pinned Environment & Container Gotchas

| Item | Verified Value (Observed) |
|---|---|
| Host tools | Linux, `podman 6.2.1`, `git 2.56.1`, `python3 3.14.10`, `gh 2.106.1`, `codex-cli 0.175.0` (zero host `docker/php/composer/go/uv/evo`) |
| Target WooCommerce baseline | `paycrypto-me-for-woocommerce` `main` @ `5b7219dfb6304bec6ac1d9eb157025991235ce8d` (`wc-main-probe`: **474 tests, 1,173 assertions, 0 errors/failures, 4 skipped in 9.909s**) |
| Primary Podman image | `localhost/paycrypto-plugin-release-tools:0.4.3` (`a2d2253a4c64`): PHP 8.3 (`gmp`, `gd`, `mysqli`, `pdo_sqlite`), Python 3.13.5, Git 2.47.3, Composer, WP-CLI, WP core `/usr/src/wordpress/` |
| Real MySQL image | `docker.io/library/mysql:8.0` (`6cd09145362d`; verified `8.0.46` in integration run) |
| OpenCodeReview binary & source | [`v1.14.11`](https://github.com/alibaba/open-code-review) @ `6bb0753a002fc6277ddb93be8980cba580362eab`; `opencodereview-linux-amd64` SHA-256 `e8548a703915a0cb71411984a252e500b71c4d6713899fc6356b94043f7aec0b` |
| `evo` source | [`v0.8.0`](https://github.com/evo-hq/evo) @ `ef9d8695b04a65e1aa958c94a987cbb0f2b6296f` (`evo-hq-cli 0.8.0`) |

**Verified container gotchas:**
- **Standalone clones in Podman:** Linked git worktrees fail inside containers without mounting the parent `.git`; always use standalone clones under `/var/tmp/eval-ai-tools/` with `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*'`.
- **WooCommerce PHPUnit:** Requires `:rw` mount (`ActivateDbDeltaTest`), must **not** set `ABSPATH=/usr/src/wordpress/` (`Cannot redeclare dbDelta()`), and needs `gmp`/`gd` (`localhost/paycrypto-plugin-release-tools:0.4.3`). Command: `podman run --rm -v /var/tmp/eval-ai-tools/<clone>:/work:rw -w /work/src/trunk localhost/paycrypto-plugin-release-tools:0.4.3 ./vendor/bin/phpunit -c phpunit.xml.dist --do-not-cache-result`.
- **OCR Git floor:** `internal/gitcmd/version.go:18` requires Git `>= 2.41.0` (`2.47.3` in `release-tools:0.4.3` is clean).
- **`evo` in offline Podman:** Mount pre-built `:ro` `/var/tmp/eval-ai-tools/evo-pydeps` (`flask`, `portalocker`, `pyyaml`, `requests`) and run `PYTHONPATH=/evo/plugins/evo/src:/evo-pydeps python3 -m evo.cli` inside `--network=none` with `--per-exp-timeout <sec>` and identical host/container worktree bind-mount paths.

*Source-level security audits and empirical counter-proofs are maintained in their owning reports: [issue-49-open-code-review.md §2](issue-49-open-code-review.md#2-source-level-security-audit--empirical-counter-proofs-v11411--6bb0753) and [evo-feasibility-study.md §7](evo-feasibility-study.md#7-security-isolation-permissions--gate-integrity-audit).*

---

## 3. Executed 6-Phase Protocol & Human Gates

### Phase 1 — External Oracle & Gate H1 (`$0` LLM)
1. Scaffolded living docs in `docs/evaluations/ai-workflows/` and linked them from [docs/README.md](../../README.md).
2. Built the immutable, schema-agnostic external Issue #6 oracle (`existing-tests.sha256`, `gate.sh`, `benchmark.sh`, `benchmark-runner.php`, criteria `C1..C8`) at `/var/tmp/eval-ai-tools/external-gate-issue6/` and counter-proved it on clean `5b7219d` (`gate.sh` `exit 0` `474/474`; `benchmark.sh` `0.0/8.0` with `C2` failing). Full specification and SHA-256 digests live in [issue-6-external-gate-spec.md](issue-6-external-gate-spec.md).
3. Verified `codex exec --help` flags at `$0` cost and obtained **Gate H1 approval (2026-12-10)** covering the external gate, isolated `CODEX_HOME`, and per-arm caps (`max 3` iterations/experiments, `900s` wall-clock).

### Phases 2 & 3 — Pilot B Controlled Comparison (Cohort A & Cohort B)
- **Anti-contamination protocol:** Fresh standalone `5b7219d` clone per arm (`origin` removed, `vendor/` copied from `wc-main-probe`), separate isolated `CODEX_HOME`, verbatim Issue #6 prompt in Stage A, hidden `:ro` oracle, and 2-stage split (Stage A autonomous -> Stage B human-guided review).
- **Phase 2 (Cohort A, Arm A1 — Baseline without `evo`):** `/var/tmp/eval-ai-tools/pilot-b-baseline/`, `codex exec` + external Podman `gate.sh`/`benchmark.sh`.
- **Phase 3 (Cohort A, Arm A2 — With `evo v0.8.0`):** `/var/tmp/eval-ai-tools/pilot-b-evo/`, `evo init/new/run/frontier` inside offline `podman run --rm` invoking `/gate/gate.sh {worktree}` and `/gate/benchmark.sh {worktree}` with kill-switches and `--no-trust-hooks`.
- **Phase 3 (Cohort B, Arm B1 — `Claude Opus 5.5 · High`):** Independent standalone clone `/var/tmp/eval-ai-tools/pilot-b-opus-baseline/` (zero visibility into Cohort A or `docs/evaluations/`) verified against the same `:ro` oracle.

### Phase 4 — Pilot A, Part 1: Zero-Leakage 5-Case Delegation & Plain Control
1. **Truncated zero-leakage clone procedure (`OCR-H1..H4`):**
   ```bash
   git clone --no-hardlinks /home/lucas/github/paycrypto-me-primitives-php /var/tmp/eval-ai-tools/ocr-bench/<C>
   git -C /var/tmp/eval-ai-tools/ocr-bench/<C> checkout --detach <SHA>
   git -C /var/tmp/eval-ai-tools/ocr-bench/<C> remote remove origin
   git -C /var/tmp/eval-ai-tools/ocr-bench/<C> for-each-ref --format='%(refname)' | xargs -r -n1 git -C /var/tmp/eval-ai-tools/ocr-bench/<C> update-ref -d
   git -C /var/tmp/eval-ai-tools/ocr-bench/<C> reflog expire --expire=now --all && git -C /var/tmp/eval-ai-tools/ocr-bench/<C> gc --prune=now
   git -C /var/tmp/eval-ai-tools/ocr-bench/<C> rev-list --all -n 1   # MUST equal <SHA>
   ```
2. **Deterministic Delegation extraction (`podman run --rm --network=none`, `:ro` binary/repo/rule, `HOME=/tmp/ocr-home`):**
   ```bash
   ocr delegate preview --repo /repo --commit <SHA> --rule /etc/ocr-rules/rule.json --format json > /out/<C>-preview.json
   ocr delegate rule    --repo /repo --commit <SHA> --rule /etc/ocr-rules/rule.json --format json <php_files...> > /out/<C>-rule.json
   ```
3. **Matched A/B blind review (`Gemini 4 Neon · High`):** Ran Phase 4B (Delegation bundle + truncated repos) and Phase 4C (Plain contract-first peer-review control on the exact same model and repos, without OCR rules) before scoring against the Sealed Ground-Truth table below.

#### Sealed Ground-Truth Reference (Withheld From Reviewer Agents Prior to Scoring)

| Case | Domain | Introducing Commit (`<SHA>`) | Parent Base | Known Defect(s) at `<SHA>` | Fix Commit(s) |
|---|---|---|---|---|---|
| **OCR-H1** | M03 Crypto / HASH160 | `5abe2d61c7d2871caa530f116cdec2dc9dc1cf3f` | `7faf94faa58d5228b7449790c3fe6f4bf27059ef` | (1) Reversed HASH160 check compares 32-byte `sha256(ripemd160($key)) !== $sha` instead of 4-byte BIP32 parent fingerprint vs child fingerprint; (2) runtime hash faults uncontained. | `2aa0194`, `85fdae1` |
| **OCR-H2** | M04 Codec / SegWit & `cjpgdk` | `90d6e07292dafbd45ce744ace04fc5b5f3c26d64` | `26c8e6e96efb187607285bc3fb5f778fac8662e1` | (1) `segwitEncode()` self-roundtrips via `segwitDecode($adapter, ...)` instead of independent qualification; (2) `cjpgdk` `segwitDecode()` calls `Bech32::decodeSegWit()` without `try/catch (Throwable)`, leaking exceptions instead of `provider_failure`. | `1979426`, `349f813`, `99d9c47` |
| **OCR-H3** | M05/C2 Choice Boundary | `052282a20221b499daa8d8bd8711be15eddde8e0` | `b227257cc3b8116f9882d543c44f544dfd4903f5` | `choiceRowPlan()` passes `$row['set']` raw without `identifier($row['set'])`, admitting empty/invalid declaration identities. | `28943b0` |
| **OCR-H4** | M05/C2 Sibling Step IDs | `288dd40358524be80bd7888b27a502b3160997ef` | `bdb44dba7b67064e08a6a8170155ef426ead7e33` | `associativeFlow()` iterates `$flow['steps']` without tracking `$seen[$local]`, silently admitting duplicate sibling step IDs. | `59f2199` |
| **OCR-L1** | Live WC Issue #6 | `94a503fe6f6af2aa68ac4aa2044435e876216f6c` | `5b7219dfb6304bec6ac1d9eb157025991235ce8d` | Live Arm A2 `exp_0002` patch (zero `.evo/` footprint); scored against code verification and external oracle. | [PR #7](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/pull/7) |

### Gate H2 & Phase 5 — Pilot A, Part 2: OpenCodeReview Native Mode (`ocr review`)
**Gate H2 (Approved 2026-12-12)** authorized 100% local read-only Native runs (`--effort medium`, `--max-tokens-budget 150000` initially, expanded to `300000`/`450000` for `OCR-H2`/`OCR-L1`, `--format json --output`). Authentication used either transient `OCR_LLM_*` container variables or — **the path actually executed** — isolated ChatGPT OAuth (`ocr auth login --no-browser` stored only in `/var/tmp/eval-ai-tools/ocr-home`, immediately revoked via `ocr auth logout` and deleted post-run; zero API keys):

```bash
podman run --rm \
  -v /var/tmp/eval-ai-tools/ocr-lab/opencodereview-linux-amd64:/usr/local/bin/ocr:ro \
  -v /var/tmp/eval-ai-tools/ocr-bench/<C>:/repo:ro \
  -v /var/tmp/eval-ai-tools/ocr-trusted-rules:/etc/ocr-rules:ro \
  -v /var/tmp/eval-ai-tools/ocr-home:/tmp/ocr-home:rw \
  -v /var/tmp/eval-ai-tools/ocr-native-out:/out:rw \
  -e HOME=/tmp/ocr-home -e OCR_NO_UPDATE=1 -e OCR_ENABLE_TELEMETRY=0 \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
  localhost/paycrypto-plugin-release-tools:0.4.3 \
  ocr review --repo /repo --commit <SHA> --rule /etc/ocr-rules/rule.json \
    --effort medium --max-tokens-budget <BUDGET> --format json --output /out/<C>-native.json
```

### Phase 6 — Consolidation, Link Gate & Cleanliness
Finalized [evo-feasibility-study.md](evo-feasibility-study.md) (all 10 sections) and [issue-49-open-code-review.md](issue-49-open-code-review.md) (all risk questions & verdicts), updated [README.md](README.md) and [docs/README.md](../../README.md), verified `python3 scripts/check-doc-links.py` (`exit 0`), confirmed protected checkouts/configs clean, and revoked/deleted `/var/tmp/eval-ai-tools/ocr-home`.

---

## 4. Reproducibility & Re-Run Checklist (For Future Evaluations)

1. Read [AGENTS.md](../../../AGENTS.md) and [README.md](README.md) before modifying or extending any evaluation.
2. Verify pinned binary/source SHA-256 digests before executing external tools inside `podman run --rm`.
3. Never weaken `:ro` isolation (`--rule` outside reviewed repo, isolated `HOME`, external `:ro` gate outside agent worktrees).
4. Withhold the Sealed Ground-Truth table from any reviewer agent until after outputs are captured.
5. Run `python3 scripts/check-doc-links.py` (`exit 0`) and verify zero untracked files outside `skills/system/` before committing.
