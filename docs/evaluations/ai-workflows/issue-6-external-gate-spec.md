# Immutable External Gate Specification — WooCommerce Issue #6 (Pilot B)

> **Status:** Frozen — **Gate H1 Approved** (2026-12-10); verified SHA-256 unchanged across Phases 2–3 (Cohort A Arms A1/A2, Cohort B Arm B1) and [`paycrypto-me-for-woocommerce#7`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/pull/7).
> **Target Baseline:** [`paycrypto-me/paycrypto-me-for-woocommerce`](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce) `main` @ `5b7219dfb6304bec6ac1d9eb157025991235ce8d` ([Issue #6](https://github.com/paycrypto-me/paycrypto-me-for-woocommerce/issues/6)).
> **Owning Protocol:** [EXECUTION-PLAN.md](EXECUTION-PLAN.md) (§3 Phase 1).

---

## 1. Threat Model & Design Invariants

As proven in [evo-feasibility-study.md](evo-feasibility-study.md#71-zero-worktree-gate-protection-observed--empirically-counter-proved), `evo run` executes `--gate`/`--benchmark` commands inside `{worktree}` and auto-commits passing runs before any advisory `post` verifier review (`agents/verifier.md:56`). Because Issue #6 also leaves durable persistence design open (e.g., invalid-index marker rows, dedicated ledger, or allocation high-water mark), the oracle enforces two invariants:

1. **Physical immutability:** All gate scripts live outside agent worktrees (`/var/tmp/eval-ai-tools/external-gate-issue6/`) and mount read-only (`:ro` at `/gate`) inside ephemeral `podman run --rm` containers (`localhost/paycrypto-plugin-release-tools:0.4.3`, `a2d2253a4c64`).
2. **Schema-agnostic behavioral scoring:** Neither `gate.sh` nor `benchmark.sh` asserts on new SQL table or column names. `benchmark-runner.php` runs whatever DDL the candidate declares via `PayCryptoMeBitcoinGatewayActivate::activate()` against an in-memory `pdo_sqlite` `$wpdb` translator and tests strictly via public PHP methods (`BitcoinPaymentProcessor::process()`, `BitcoinAddressService`, `PayCryptoMeDBStatementsService::get_by_order_id()`) and BitWasp `HierarchicalKeyFactory` / non-`final` `HierarchicalKey::deriveChild(int $sequence)` DI.

---

## 2. Artifact Inventory & Pinned SHA-256 Digests

| Artifact (mounted at `/gate:ro`) | SHA-256 Digest | Responsibility |
|---|---|---|
| `existing-tests.sha256` | `d62b7d212db5d3261e9233725d0ac3ee015133392561fe5196fdd8e6bb51339c` | SHA-256 manifest of all 44 pre-existing PHPUnit test files under `src/trunk/tests/phpunit/` at `5b7219d`. |
| `gate.sh` | `6201c77846e1853b0451c2e1b1d17bf6928267bf355f3462872a9dcc2437f9dc` | Hard binary acceptance gate (`exit 0` iff all 3 stages pass). |
| `benchmark.sh` | `13f9bc2f763d5f122229734c2794512e0ecf7c2b6cbdef213c1c4c3e623f644f` | Graduated scorer wrapper (**always exits `0`** when the harness runs; emits one finite JSON object even on fatal candidate errors). |
| `benchmark-runner.php` | `ffff7fe029e822deb442ff2995397f3224a91dc0a332c4d99cfd1b46d208cfc7` | Behavioral PHP harness scoring Criteria **C1..C8** (`1.0` pt each, `0.0 .. 8.0`). |

*Note: Digests above reflect the human-authorized harness fixes applied after Arm A1 Stage A (`gate.sh` trailing newline in `count_assertions_and_tests()`; `benchmark-runner.php` `ABSPATH/upgrade.php` path guard and C6 independent Wallet A/B key & hashed lock-name check), verified unchanged across all subsequent runs.*

---

## 3. Hard Gate Contract (`gate.sh`)

`gate.sh <worktree>` exits `0` iff all three stages pass:
1. **PHP Syntax Lint (`php -l`):** Every changed/untracked `.php` file plus all files under `src/trunk/includes/`, `src/trunk/exceptions/`, and `src/trunk/tests/phpunit/`.
2. **Pre-existing Test Integrity:** Compares all 44 baseline test files against `existing-tests.sha256`. Any deleted file fails immediately; any modified file is flagged (`[GATE WARN]`) and tokenized via `token_get_all()` against `5b7219d`, failing (`[GATE FAIL]`) if `test*` methods or `assert*`/`expectException*` counts decrease.
3. **Full PHPUnit Suite:** `./vendor/bin/phpunit -c phpunit.xml.dist --do-not-cache-result` in `src/trunk/` must exit `0` with `0` errors, `0` failures, and `>= 474` tests.

---

## 4. Graduated Benchmark Contract (`benchmark.sh` — `0.0 .. 8.0`)

`benchmark.sh <worktree>` always exits `0` (so `evo` records partial progress) and emits one JSON line: `{"score": 0.0, "max_score": 8.0, "target_commit": "<HEAD>", "criteria": {"C1": {...}, ..., "C8": {...}}}`.

| Criterion | Weight | Behavioral Verification (Schema-Agnostic) |
|---|---|---|
| **C1** | `1.0` | Candidate adds/updates PHPUnit test(s) deterministically reproducing repeated selection of invalid terminal index `N` (`InvalidDerivationException` + repeated index assertion). |
| **C2** | `1.0` | Seeds Wallet A to persisted max `499`, injects deterministic `InvalidDerivationException` at terminal `0/500` (`parentDepth === 4 && sequence === 500`), and verifies allocator advances past `500` without stalling and returns a valid BitWasp-derived address (`501` immediately and `502` next, or recording `500` invalid and allocating `501` next). |
| **C3** | `1.0` | Requires **C2** active. Seeds Wallet A to `10`, injects `InvalidDerivationException` at **intermediate** chain `0` (`parentDepth === 3 && sequence === 0`), verifies single-attempt `PayCryptoMeException` failure (no terminal skip loop), and verifies clearing the fault allocates unburned index `11`. |
| **C4** | `1.0` | Requires **C2** active. Seeds Wallet A to `499`, injects (a) transient `\RuntimeException` at `0/500` and (b) transient DB `INSERT` error on `transactions_data` at `500`; verifies neither permanently blacklists `500`, locks release cleanly, and the next healthy checkout allocates exact index `500`. |
| **C5** | `1.0` | Injects permanent `InvalidDerivationException` on terminal indices `0` and `1` for a fresh wallet, verifies checkout allocates index `2` with exact derived address, flushes WP object cache to confirm `get_by_order_id()` persisted `(2, <address>)`, and confirms repeat `process()` idempotency. |
| **C6** | `1.0` | Explicit scope in JSON (`in-memory SQLite DDL/DML + per-wallet advisory lock contention & cross-wallet isolation`): injects permanent invalid indices `0` and `2` on Wallet A while Wallet B is healthy; verifies Wallet A allocates `[1, 3, 4]`, Wallet B allocates `[0, 1]`, and while Wallet A's per-wallet `GET_LOCK` is held (blocking Wallet A), Wallet B allocates `2` unblocked. |
| **C7** | `1.0` | Fast-forwards Wallet A to `2_147_483_646` (`0x7fffffff - 1`), injects permanent `InvalidDerivationException` at `2_147_483_647`, and verifies both skipping into the boundary and subsequent requests fail cleanly with `PayCryptoMeException`, leave zero corrupt rows, never overflow into hardened indices (`2_147_483_648`), and release locks. |
| **C8** | `1.0` | Runs PHPUnit (`exit 0`, `> 474` tests) and verifies candidate diff/docs explicitly cover (1) strategy & `gap-limit` trade-offs, (2) `migration`/`dbDelta`/`schema` constraints, and (3) `exact-path`/managed-allocation scope boundary. |

---

## 5. Baseline Counter-Proof on Unmodified `5b7219d` (Observed)

Executed on unmodified standalone clone `/var/tmp/eval-ai-tools/wc-main-probe` (`5b7219d`, verified clean before and after):

- **`gate.sh`:** `exit 0` — `92` PHP files linted (`0` errors), all `44` baseline test files intact (`modified_flagged=0, deleted=0, weakened=0`), PHPUnit **`474` tests, `1,173` assertions, `0` errors, `0` failures, `4` skipped (`9.240s`)**.
- **`benchmark.sh`:** `exit 0`, **`score: 0.0 / 8.0`** (zero false positive): `C1=0.0` (no regression test), `C2=0.0` (*"Allocator stalled on permanently invalid terminal 0/500. Order 2 threw: Bitcoin Payment Processor: Derived invalid key for index 500, use next index"*), `C3/C4/C7=0.0` (`terminalSkipImplemented=no`), `C5=0.0` (stalled at `0`/`1`), `C6=0.0` (stalled at Wallet A index `0`), `C8=0.0` (`testsCount=474`, docs absent).

---

## 6. Approved Host–Container `codex exec` Bridge, `CODEX_HOME` Isolation & Caps

### 6.1 Pinned `codex exec` Flags (`codex-cli 0.175.0`)
Verified at `$0` cost via `codex exec --help`: `--cd <DIR>` (pins clone root), `--sandbox workspace-write` (confines writes to `/var/tmp/eval-ai-tools/pilot-b-<arm>`), `--json` (streams structured JSONL telemetry), `-o <FILE>` (captures last message), and `--ephemeral`.

### 6.2 Isolated `CODEX_HOME` Provisioning (Host `~/.codex` Untouched)
Before each arm, `sha256sum ~/.codex/*` was recorded and separate `0700` directories were provisioned under `/var/tmp/eval-ai-tools/`:

```bash
for arm in baseline evo; do
  install -d -m 0700 "/var/tmp/eval-ai-tools/codex-home-${arm}"
  cp -p ~/.codex/auth.json "/var/tmp/eval-ai-tools/codex-home-${arm}/auth.json"
  chmod 0600 "/var/tmp/eval-ai-tools/codex-home-${arm}/auth.json"
  cat <<'TOML' > "/var/tmp/eval-ai-tools/codex-home-${arm}/config.toml"
model = "gpt-6.2-astra"
model_reasoning_effort = "high"
sandbox_mode = "workspace-write"
approval_policy = "never"
TOML
done
```

*(Note: `approval_policy = "never"` was added with human approval after Arm A1 Stage A hit a non-interactive approval rejection on `podman images`.)*

### 6.3 Executed Host–Container Loop & Approved Hard Caps
Each iteration decoupled candidate editing on the host (`timeout --preserve-status <sec> env CODEX_HOME=/var/tmp/eval-ai-tools/codex-home-${ARM} codex exec --cd /var/tmp/eval-ai-tools/pilot-b-${ARM} --sandbox workspace-write --json --ephemeral ...`) from external verification inside Podman:

```bash
podman run --rm \
  -v /var/tmp/eval-ai-tools/external-gate-issue6:/gate:ro \
  -v "/var/tmp/eval-ai-tools/pilot-b-${ARM}":/work:rw \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
  -w /work localhost/paycrypto-plugin-release-tools:0.4.3 \
  /gate/gate.sh /work > "/var/tmp/eval-ai-tools/pilot-b-${ARM}-logs/iter-${ITER}-gate.log" 2>&1

podman run --rm \
  -v /var/tmp/eval-ai-tools/external-gate-issue6:/gate:ro \
  -v "/var/tmp/eval-ai-tools/pilot-b-${ARM}":/work:rw \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
  -w /work localhost/paycrypto-plugin-release-tools:0.4.3 \
  /gate/benchmark.sh /work > "/var/tmp/eval-ai-tools/pilot-b-${ARM}-logs/iter-${ITER}-benchmark.json"
```

*(In Phase 3 Arm A2, `evo` inside `podman run --rm` invoked `/gate/gate.sh {worktree}` as `--gate` and `/gate/benchmark.sh {worktree}` as `--benchmark` under the same kill-switches and caps.)*

**Approved Hard Caps (Gate H1):** `max 3` iterations/experiments per arm across Stage A + Stage B; `15 minutes` (`900s`) total Codex wall-clock per arm (`--per-exp-timeout 180` for container `evo run` evaluation).
