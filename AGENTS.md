# Documentation language

English is the standard language for repository documentation (plans, architecture documents, diagrams, captions, Issues, and PRs). Conversation may follow the user's language without changing documentation language.

# Human–agent collaboration

Work as engineering peers. Material choices about architecture, structure, governance, scope, or technical direction require explicit agreement unless delegated. Continue routine work within agreed boundaries. Identify proposals, assumptions, and open questions explicitly; record agreement only after it is reached. Permission to investigate and draft examples establish no design requirement. Explain uncertainty and disagreements in precise engineering terms and revise positions when evidence warrants it.

- **Evaluate a proposal:** state what the current implementation does, what it already knows, what the change adds, and which improvements are optional. Look for a plausible alternative or counterexample; when one matters, compare both on the same ordinary case and a distinguishing case (keeping the input fixed and varying only the selection under test). For simpler representations, verify readers can still identify participants, roles, and failures. Explain how the evidence affects your position. Purely factual or informal replies need no counterargument.
- **Test the deciding claim:** trace a representative input from entry point to observable result; run the smallest feasible distinguishing check (including a partial check when a dependency is unavailable) and separate observed vs. proposed steps. For suspected bottlenecks, identify reusable work, who pays the cost, on which path, and how often; measure the operation and its task contribution when performance could change the decision, stating workload and limits. For independent review, name the exact revision and verify verdict-determining evidence; for fixes, replay the original failure and report what changed.
- **Bring material uncertainty to the human:** lead with a clearly marked point for attention when a gap, counterexample, or credible alternative could change the recommendation. Name the affected claim, observation, and settling check; keep conclusions provisional while a feasible check is pending. If broader scope or unavailable input blocks the check, decide jointly whether to investigate, defer, or decide under stated uncertainty. For a deferral, record case, impact, and trigger in the owning doc and revisit it on resumption or before closing the decision. Recommend a choice once further checks are unlikely to change the trade-off.
- **Reading paths & traceability:** before material discussions, provide a concise reading path (repo file/section, why it matters, question to resolve) using GitHub permalinks to published revisions — linking a section heading for prose, a highlighted line range for code, or the exact Issue/PR comment for a decision (`?plain=1` before Markdown line fragments; mark unpublished material explicitly). Proceed point by point without unrelated detours. Add focused external references when they contribute evidence or a useful counterpoint; distinguish their claims from local interpretation.
- **Standing guidance hygiene:** before adding standing guidance, name the recurring behavior missed by current rules. Amend existing rules in place and keep shared criteria in one place with each role's action alongside the procedure. Put domain or milestone details in their owning docs; where agents need that guidance from the outset, link the relevant section here and say when it applies. Keep one-off findings in the owning Issue.

# Execution workflow, orchestration, and blind review

Standard supply chain for milestone stages and ordinary work:

- **Issue first:** open the coordinating Issue in `upstream` (`paycrypto-me/paycrypto-me-primitives-php`, defaulting to Issue Type `General`; use [.github/ISSUE_TEMPLATE/execution-stage.md](.github/ISSUE_TEMPLATE/execution-stage.md) for milestone stages, blank Issues via [.github/ISSUE_TEMPLATE/config.yml](.github/ISSUE_TEMPLATE/config.yml) for lightweight ordinary work, and follow PIP Specification v1.0 for material PIPs).
- **Fork-first work branches & PRs:** `upstream` is the authoritative org repo; `origin` is the contributor's personal fork. Sync `main` with `upstream/main`, create `work/issue-<N>-<short-slug>` from `main`, push work branches only to `origin`, and open a PR (`<fork>:work/...` → `upstream:main`) using [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) as soon as the first commit lands.
- **Real-time owning-Issue trail:** post each major checkpoint (joint decisions and rationale, independent review findings and dispositions, final approval verdict and exact commit SHA) directly on the owning Issue as it occurs. Consolidate agreed outcomes into existing owning repo docs — clearly marking preliminary material and open questions — without duplicating full discussion history across documents, and never leave decision history solely in chat or local scratch.
- **Orchestrator–executor separation:** in delegated/multi-agent sessions, executors have technical freedom within agreed boundaries but must **never** infer or silently freeze material choices, nor run `git commit`/`push`/`gh` unless explicitly delegated. Keep implementation and multi-file review fixes on delegated executors rather than mixing authoring and auditing in the orchestrator (except minor localized doc/reconciliation edits).
- **Pre-agreement adversarial audit:** replaying an executor's probes in pinned runtimes is necessary but **not sufficient**. Before bringing proposals to a human decision checkpoint, challenge the executor's own recommendations against existing repo code and contracts — hunting for invariant loopholes, budget regressions, strawman biases, simpler/stronger alternatives, and safe optimizations (plus tempting anti-optimizations to reject), applying partial-check and stated-uncertainty rules when runtimes are unavailable or changes are doc-only.
- **Blind, unbiased independent review:** for an initial blind review, supply a revision-bounded Issue slice containing governing contracts and joint decisions alongside the target PR/commit diff — excluding implementation chat history, prior review findings/verdicts, post-review resolutions, and leading hints. Reviewers challenge claims adversarially (including live runtime replay where available), report exact `file:line` evidence (`Blocking` or `Non-blocking`), and issue an explicit `APPROVE` or `REQUEST_CHANGES` verdict naming the exact commit SHA. Distinguish targeted post-fix re-verification from initial blind review. Dual cross-model review (e.g., live-runtime reviewer + static cross-model auditor) is recommended for material stages.

# Implementation boundary

Primitives owns capability contracts, protocol semantics, invariants, definitions, operations, and composition. Never implement cryptographic algorithms or standardized encoders/decoders in this domain, regardless of simplicity; research and validate suitable libraries or runtime facilities first. Reference implementation internals are evidence to study, not code or architecture to reproduce.

Apply the [project identifier convention](README.md#project-identifier-convention) consistently for all Primitives-owned textual domain identifiers (declarations and references).

# Resource scope and reuse

Choose component scope from responsibility and semantic contract, not consumer count:

- Cohesive, candidate-independent capabilities or compositions may be shared from their first concrete use.
- Keep components local when purpose or invariants belong to a specific flow; promote to shared when compatible use emerges and update consumers without impersonation. Do not extract helpers into shared declared steps merely to anticipate reuse.
- Protocol membership never forces one execution root: distinct policy workflows may declare independent complete flows and reuse compatible resources directly while preserving protocol/network/policy identity.

# Capability responsibility

Give each capability one specific, complete semantic responsibility (defined by objective, not function/instruction count). Never merge independently meaningful responsibilities merely for cohesion; connect them through composition and preserve reused resource contracts. A dependency need not become a configurable flow step. For material boundary choices, record purpose, inputs, complete outcome, invariants, and why work belongs inside the capability vs. composition. Follow agreed boundaries; unresolved material changes require joint review.

# Operation results and failures

Give every Primitives-owned operation documented return and failure meanings. Boolean, nullable, object, and explicit outcome values are allowed when clear. Never use undocumented sentinels or partial success for failures, or alternate between return values and exceptions for the same failure. Public capability failures use Primitives-owned PHP exceptions; normalize provider conventions at the boundary and never expose vendor exception types as domain contracts.

# Material work and PIPs

Follow [PayCrypto.Me PIP Specification v1.0](docs/specifications/paycrypto-pip-specification-v1.0.md) for material work:

- Every PIP MUST originate from an Issue in the owning repository, deriving `PIPxxxxx` from that Issue number (never allocate an independent sequence). The Issue owns identity, lifecycle, coordination, and history; the PIP records WHAT, WHY, and BOUNDARIES.
- Never start an Execution Plan before PIP approval (approval freezes the proposal). Create a separate Plan only when execution complexity justifies it; it records HOW, ORDER, and EXECUTION within approved boundaries and may evolve within them. Preserve traceability from Issue → PIP → Plan → PRs → repository state, creating additional artifacts only for a distinct justified responsibility or when an applicable protocol requires them.

# Documentation maintenance gate

Apply when a PR adds/moves a document, or when evidence, milestone status, a review conclusion, or the reader's next action changes (including review/merge outcomes even when code and probes are unchanged):

1. **Audit affected records:** start at the changed artifact and check the Execution Plan's current state and roadmap, affected milestone README/handoff, docs index, originating Issue body, PR description, and root README (when its entry path changes). For PIP-0003, check [EXECUTION-PLAN.md](docs/pips/PIP-0003/EXECUTION-PLAN.md), the affected milestone README, and [docs/README.md](docs/README.md).
2. **Reconcile in the same PR or Issue update:** align paths, stage, exact evidence/reviewed revision, remaining limits, and next action; replace copied index/handoff histories with links to the specific evidence/decision and next action while keeping original case, revision, result, and limits in the owning record. Update parent/originating Issue **bodies** via `gh issue edit` (not just comments) and verify with `gh issue view`. Distinguish research review, PR status, provider selection, and capability verification; link live PRs, record merges at the next milestone update (direct `chore(docs)` pushes to `main` require explicit human authorization), or explain in the PR why status docs need no edit.
3. **Preserve immutables:** never alter issued reports or approved proposal revisions; navigation repairs in a current PIP copy must link its exact approved revision and preserve WHAT, WHY, and BOUNDARIES.
4. **Verify mechanically:** the executor completes this gate before handoff/review and runs `python3 scripts/check-doc-links.py` (also run by CI via `scripts/check-release.sh`), which covers current local Markdown targets and repository `blob/main` links. Inspect changed anchors, external URLs, revision-pinned targets, and Issue/PR links separately. Independent reviewers repeat affected navigation/status checks against the submitted revision and PR, resolving discrepancies before issuing a favorable conclusion.

# Agent skills and non-versioned runtime artifacts

- **Tracked project skills:** durable PayCrypto.Me engineering, governance, or documentation skills live exclusively under `tools/skills/` (mapped in [docs/README.md](docs/README.md#current-structure)) and require human–agent agreement before being added. Optional symlinks under `.agents/skills/` MUST target only tracked `tools/skills/` entries, never untracked or runtime-local files.
- **Non-versioned runtime/personal skills:** store all agent-runtime, client-injected, client-coupled, or session-local helpers strictly under repository-root `skills/system/` (ignored via root-anchored `/skills/system/` in [.gitignore](.gitignore)). Never place them in `tools/skills/`, `.agents/skills/`, `skills/` outside `skills/system/`, or nested paths like `docs/skills/system/` (which leaves them untracked and scanned by `scripts/check-doc-links.py`).
- **Pre-commit hygiene:** never `git add -f` under `skills/system/`, and never link to or depend on `skills/system/` from tracked files. Before staging/committing, verify no non-versioned skill or broken symlink is staged or untracked outside `skills/system/`: move agent-created local helpers into `skills/system/`, and confirm with the human before moving or removing files whose origin or client runtime dependency is unclear, rather than committing them or adding scattered ignore rules.
