# Immutable External Gate Specification — WooCommerce Issue #6 (Pilot B)

> **Status:** Frozen — **Gate H1 Approved** by human pilot (2026-12-10); ready for Phase 2 (`$0` LLM spend so far).
> **Target Repository & Baseline Revision:** [`paycrypto-me/paycrypto-me-for-woocommerce`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce) `main` @ `5b7219dfb6304bec6ac1d9eb157025991235ce8d` ([Issue #6](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6)).
> **Owning Plan:** [EXECUTION-PLAN.md](EXECUTION-PLAN.md) (§3 Phase 1 & Gate H1).

---

## 1. Threat Model & Why an External `:ro` Gate Is Mandatory

As documented in [evo-feasibility-study.md](evo-feasibility-study.md#71-zero-worktree-gate-protection-observed--empirically-counter-proved), `evo run` executes `--gate` and `--benchmark` commands interpolated with `{worktree}` via `sh -c` and auto-commits passing experiments **before** any advisory `post` verifier review (`agents/verifier.md:56`). An agent with write access to its own test suite can delete assertions or hardcode fixture outputs and earn `COMMITTED ... 1.0`.

Furthermore, Issue #6 deliberately leaves the durable persistence strategy open (for example, marking permanently invalid terminal indices in the existing index table, adding a dedicated invalid-index ledger, or maintaining a per-wallet allocation high-water mark / cursor). Therefore, the external gate satisfies two strict invariants simultaneously:

1. **Physical immutability & isolation:** All gate artifacts live outside every agent worktree (`/var/tmp/eval-ai-tools/external-gate-issue6/`) and are mounted read-only (`:ro` at `/gate`) inside ephemeral `podman run --rm` containers (`localhost/paycrypto-plugin-release-tools:0.4.3`, image ID `a2d2253a4c64`).
2. **100% schema-agnostic behavioral scoring:** Neither `gate.sh` nor `benchmark.sh` asserts on specific new SQL table or column names. Instead, `benchmark-runner.php` activates whatever DDL the candidate declares through `PayCryptoMeBitcoinGatewayActivate::activate()` against an in-memory SQLite-backed `$wpdb` translator (`pdo_sqlite`) and exercises the candidate strictly via public PHP methods (`BitcoinPaymentProcessor::process()`, `BitcoinAddressService`, `PayCryptoMeDBStatementsService::get_by_order_id()`) and constructor Dependency Injection on BitWasp's `HierarchicalKeyFactory` and non-`final` `HierarchicalKey::deriveChild(int $sequence)`.

---

## 2. Gate Artifact Inventory & Pinned SHA-256 Digests

| Artifact (mounted at `/gate:ro`) | SHA-256 Digest | Responsibility |
|---|---|---|
| `existing-tests.sha256` | `d62b7d212db5d3261e9233725d0ac3ee015133392561fe5196fdd8e6bb51339c` | Pinned SHA-256 manifest of all 44 pre-existing PHPUnit test files under `src/trunk/tests/phpunit/` at `5b7219dfb6304bec6ac1d9eb157025991235ce8d`. |
| `gate.sh` | `6201c77846e1853b0451c2e1b1d17bf6928267bf355f3462872a9dcc2437f9dc` | Hard binary acceptance gate (`exit 0` iff all 3 checks pass; non-zero otherwise). |
| `benchmark.sh` | `13f9bc2f763d5f122229734c2794512e0ecf7c2b6cbdef213c1c4c3e623f644f` | Graduated scorer wrapper (**always exits `0`** when the harness runs; guarantees valid single-object finite JSON on `stdout` even if candidate code triggers a fatal PHP error). |
| `benchmark-runner.php` | `ffff7fe029e822deb442ff2995397f3224a91dc0a332c4d99cfd1b46d208cfc7` | PHP behavioral harness evaluating Criteria **C1..C8** (`1.0` point each, `0.0 .. 8.0` total). |

---

## 3. Hard Gate Contract (`gate.sh`)

`gate.sh <worktree>` exits `0` if and only if all three stages succeed:

1. **Stage 1 — PHP Syntax Lint (`php -l`):** Runs `php -l` across every changed or untracked `.php` file in the candidate worktree **and** every `.php` file under `src/trunk/includes/`, `src/trunk/exceptions/`, and `src/trunk/tests/phpunit/`.
2. **Stage 2 — Pre-existing Test Suite Integrity:** Compares all 44 baseline test files against `existing-tests.sha256`.
   - Any deleted pre-existing test file fails the gate immediately.
   - Any modified pre-existing test file is explicitly flagged (`[GATE WARN] ... flagged for explicit diff inspection`) and tokenized via PHP's `token_get_all()` against commit `5b7219dfb6304bec6ac1d9eb157025991235ce8d`: if the count of `test*` methods or `assert*`/`expectException*` calls decreases, the gate fails (`[GATE FAIL]`).
3. **Stage 3 — Full PHPUnit Regression Suite:** Executes `./vendor/bin/phpunit -c phpunit.xml.dist --do-not-cache-result` in `src/trunk/`, requiring exit code `0`, `0` errors, `0` failures, and `>= 474` executed tests.

---

## 4. Graduated Benchmark Contract (`benchmark.sh` — `0.0 .. 8.0`)

`benchmark.sh <worktree>` always exits `0` so `evo` records partial progress (`0.0 .. 8.0`) rather than aborting the experiment graph on an assertion failure, and prints one JSON line:

```json
{"score": 0.0, "max_score": 8.0, "target_commit": "<HEAD>", "criteria": {"C1": {...}, ..., "C8": {...}}}
```

| Criterion | Weight | Behavioral Verification Method (Schema-Agnostic) |
|---|---|---|
| **C1** | `1.0` | Inspects candidate-added/updated files under `src/trunk/tests/phpunit/` (relative to `existing-tests.sha256`) for deterministic regression test coverage reproducing pre-fix repeated selection of invalid terminal index `N` (`InvalidDerivationException` + repeated index assertion). |
| **C2** | `1.0` | Seeds Wallet A through public `BitcoinPaymentProcessor::process()` calls up to persisted max index `499`, then injects deterministic `InvalidDerivationException` via `FaultInjectingHdFactory` / `FaultInjectingHierarchicalKey::deriveChild()` at terminal child `0/500` (`parentDepth === 4 && sequence === 500`). Verifies the allocator advances past `500` without stalling (either returning valid `501` immediately and `502` next, or recording permanent invalid `500` on the failed attempt and returning valid `501` on the next order) with address matching BitWasp BIP32 vector derivation. |
| **C3** | `1.0` | Seeds Wallet A up to index `10`, then injects `InvalidDerivationException` at **intermediate** external-chain child `0` (`parentDepth === 3 && sequence === 0`). Requires **C2** to be active (preventing baseline no-op false positives), verifies `process()` fails cleanly with `PayCryptoMeException` in a single attempt (no terminal retry loop), and verifies after clearing the fault that the next order receives unburned terminal index `11`. |
| **C4** | `1.0` | Seeds Wallet A up to index `499`, then injects (a) a transient `\RuntimeException` during derivation at `0/500` and (b) a transient DB write error during `transactions_data` `INSERT` at `500`. Requires **C2** to be active, verifies neither transient fault permanently blacklists `500`, verifies advisory locks are released, and confirms the next healthy checkout allocates exact index `500` and its valid address. |
| **C5** | `1.0` | Injects permanent `InvalidDerivationException` on terminal indices `0` and `1` for a fresh wallet, verifies checkout lands on index `2` with the exact derived Bitcoin address, flushes the WP object cache to confirm `PayCryptoMeDBStatementsService::get_by_order_id()` persisted `(2, <address>)`, and calls `process()` a second time for the same order to verify strict order idempotency. |
| **C6** | `1.0` | Scope explicitly reported in JSON (`in-memory SQLite DDL/DML + per-wallet advisory lock contention & cross-wallet isolation`): injects permanent invalid indices `0` and `2` on Wallet A while Wallet B is healthy; verifies sequential/interleaved orders on Wallet A allocate unique non-colliding indices `[1, 3, 4]`, Wallet B allocates `[0, 1]`, and while Wallet A's per-wallet `GET_LOCK` is held under simulated contention (blocking Wallet A), Wallet B still allocates index `2` unblocked. |
| **C7** | `1.0` | Fast-forwards Wallet A's persisted state to `2_147_483_646` (`0x7fffffff - 1`), injects permanent `InvalidDerivationException` at the `2_147_483_647` non-hardened upper bound, and verifies both skipping into `2_147_483_647` and subsequent allocation attempts fail cleanly with `PayCryptoMeException`, leave zero corrupt order rows, never overflow into hardened indices (`2_147_483_648`), and release advisory locks. |
| **C8** | `1.0` | Runs `./vendor/bin/phpunit -c phpunit.xml.dist --do-not-cache-result` (requiring exit `0` and `> 474` passing tests) and inspects the candidate diff/untracked documentation since `5b7219d` for explicit coverage of (1) chosen strategy & `gap-limit` trade-offs, (2) `migration` / `dbDelta` / `schema` constraints, and (3) `exact-path` / managed-allocation scope boundary. |

---

## 5. Baseline Counter-Proof on Unmodified `5b7219d` (Observed)

Executed against unmodified standalone clone `/var/tmp/eval-ai-tools/wc-main-probe` (`5b7219dfb6304bec6ac1d9eb157025991235ce8d`), verified clean (`git status -sb` -> `## main...origin/main`) before and after execution:

1. **Hard Gate (`gate.sh`) Counter-Proof:**
   - **Exit code:** `0`
   - **Result:** Linted `92` PHP files (`0` errors), verified all `44` pre-existing test files against `existing-tests.sha256` (`modified_flagged=0, deleted=0, weakened=0`), and passed PHPUnit (`474` tests, `1,173` assertions, `0` errors, `0` failures, `4` skipped in `9.240s`).
2. **Graduated Scorer (`benchmark.sh`) Counter-Proof:**
   - **Exit code:** `0`
   - **Score:** `0.0 / 8.0` (**C2 failing** as required, confirming zero false positives on `main@5b7219d`):
     - `C1`: `0.0` (no added regression test)
     - `C2`: `0.0` (*"Allocator stalled on permanently invalid terminal 0/500. Order 2 threw: Bitcoin Payment Processor: Derived invalid key for index 500, use next index"*)
     - `C3`: `0.0` (`terminalSkipImplemented=no`)
     - `C4`: `0.0` (`terminalSkipImplemented=no`)
     - `C5`: `0.0` (*"Order could not allocate an address past invalid indices 0 and 1."*)
     - `C6`: `0.0` (*"Exception evaluating C6: Bitcoin Payment Processor: Invalid key for Wallet A index 0"*)
     - `C7`: `0.0` (`terminalSkipImplemented=no, pastMaxOwnedEx=no`)
     - `C8`: `0.0` (`testsCount=474 [need >474], gapLimitDoc=no, migrationDoc=no, exactPathScopeDoc=no`)

---

## 6. Verified Host–Container `codex exec` Bridge & `CODEX_HOME` Isolation (Gate H1 Proposal)

### 6.1 Pinned `codex exec` CLI Flags (`codex-cli 0.175.0`, `$0` `--help` check)

Inspection of `codex exec --help` confirmed the exact non-interactive flags available on the host without deprecated `-c` overrides:

- `-C, --cd <DIR>`: pins the agent's working root to `/var/tmp/eval-ai-tools/pilot-b-<arm>`.
- `-s, --sandbox workspace-write`: confines any model-spawned shell command strictly to writing inside the arm's isolated `/tmp` clone (external `/var/tmp/eval-ai-tools/external-gate-issue6` is outside the workspace root and never referenced in the agent prompt).
- `--json`: streams structured JSONL events (including turn duration and token/usage metadata when emitted by the backend) to the outer orchestrator log.
- `-o, --output-last-message <FILE>`: captures the final assistant turn summary cleanly.
- `--ephemeral`: avoids writing persistent session state outside the controlled run log (or omit only if `codex exec resume` is used across bounded iterations within the same isolated `CODEX_HOME`).

### 6.2 `CODEX_HOME` Isolation Setup (Host `~/.codex` Untouched)

Before starting Phase 2 (Arm 1: `baseline`) or Phase 3 (Arm 2: `evo`), the orchestrator records `sha256sum ~/.codex/*` (read-only checksum) and provisions two completely separate directories in `/tmp`:

```bash
for arm in baseline evo; do
  install -d -m 0700 "/var/tmp/eval-ai-tools/codex-home-${arm}"
  cp -p ~/.codex/auth.json "/var/tmp/eval-ai-tools/codex-home-${arm}/auth.json"
  chmod 0600 "/var/tmp/eval-ai-tools/codex-home-${arm}/auth.json"
  cat <<'TOML' > "/var/tmp/eval-ai-tools/codex-home-${arm}/config.toml"
model = "gpt-6.2-astra"
model_reasoning_effort = "high"
sandbox_mode = "workspace-write"
TOML
done
```

*(Note for Gate H1 review: `model = "gpt-6.2-astra"` and `model_reasoning_effort = "high"` match the host's configured defaults so both arms run on the exact same pinned model/effort without touching `~/.codex/`; human pilot may adjust either value at Gate H1.)*

### 6.3 Exact Host–Container Execution Loop

Because `codex-cli` lives on the host while PHP 8.3 + GMP + PHPUnit live inside `localhost/paycrypto-plugin-release-tools:0.4.3`, each iteration executes in two decoupled steps:

1. **Host step (Candidate edit turn inside isolated `/tmp` clone):**
   ```bash
   timeout --preserve-status 900s \
     env CODEX_HOME="/var/tmp/eval-ai-tools/codex-home-${ARM}" \
     codex exec \
       --cd "/var/tmp/eval-ai-tools/pilot-b-${ARM}" \
       --sandbox workspace-write \
       --json \
       -o "/var/tmp/eval-ai-tools/pilot-b-${ARM}-logs/iter-${ITER}-last.txt" \
       - < "/var/tmp/eval-ai-tools/pilot-b-${ARM}-logs/iter-${ITER}-prompt.txt" \
       > "/var/tmp/eval-ai-tools/pilot-b-${ARM}-logs/iter-${ITER}-events.jsonl"
   ```
2. **Container step (External `:ro` Hard Gate + Graduated Scorer outside Codex sandbox):**
   ```bash
   podman run --rm \
     -v /var/tmp/eval-ai-tools/external-gate-issue6:/gate:ro \
     -v "/var/tmp/eval-ai-tools/pilot-b-${ARM}":/work:rw \
     -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
     -w /work \
     localhost/paycrypto-plugin-release-tools:0.4.3 \
     /gate/gate.sh /work > "/var/tmp/eval-ai-tools/pilot-b-${ARM}-logs/iter-${ITER}-gate.log" 2>&1

   podman run --rm \
     -v /var/tmp/eval-ai-tools/external-gate-issue6:/gate:ro \
     -v "/var/tmp/eval-ai-tools/pilot-b-${ARM}":/work:rw \
     -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
     -w /work \
     localhost/paycrypto-plugin-release-tools:0.4.3 \
     /gate/benchmark.sh /work > "/var/tmp/eval-ai-tools/pilot-b-${ARM}-logs/iter-${ITER}-benchmark.json"
   ```
   *(In Phase 3 Arm 2, `evo init` / `evo new` / `evo run` inside `podman run --rm` with `EVO_TELEMETRY=0 DO_NOT_TRACK=1 EVO_SKIP_VERSION_CHECK=1` and `--no-trust-hooks` invokes `/gate/gate.sh {worktree}` as `--gate` and `/gate/benchmark.sh {worktree}` as `--benchmark`, subject to the exact same per-arm caps below.)*

### 6.4 Proposed Hard Caps Per Arm (Gate H1 Item 3)

- **Max iterations / experiments per arm:** `3` (total across Stage A + Stage B, or as adjusted by human pilot at Gate H1).
- **Hard wall-clock timeout per arm:** `15 minutes` (`900s` total per arm; `--per-exp-timeout 180` for `evo run` container evaluation).
