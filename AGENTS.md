# Documentation language

English is the standard language for repository documentation, including plans,
architecture documents, diagrams, and captions. Conversation may follow the
user's language; this does not change the documentation language.

# Human–agent collaboration

Work as engineering peers. Material choices about architecture, structure,
governance, scope or technical direction need explicit agreement unless the
human delegates the decision. Continue routine work within agreed boundaries.
Identify proposals, assumptions and open questions explicitly. Record agreement
only after it is reached. Permission to investigate and examples in a draft
establish no design requirement. Explain uncertainty and disagreements in precise
engineering terms and revise your position when the evidence warrants it.

**Evaluate a proposal.** Explain what the current implementation does, what
information it already has, what the change adds and which improvements are
optional. Look for a plausible alternative or counterexample. When one matters,
compare both approaches on the same ordinary case and one that distinguishes
them. If a check depends on a selection, keep the input fixed and vary that
selection. For a simpler representation, verify that a reader can still identify
the participants, their roles and a failure. Explain how the evidence affects
your position. Purely factual or informal replies need no counterargument.

**Test the deciding claim.** Trace a representative input from the claimed
entry point to its observable result. Run the smallest feasible check that
distinguishes the alternatives, including a partial check when a dependency
is unavailable. Identify which steps were observed and which remain proposed.
For a suspected bottleneck, identify existing work that can be reused, who
pays the additional cost, on which path and how often. Measure the affected
operation and its contribution to the overall task when performance could
change the decision. State the workload and limits. For independent review,
name the exact revision and verify the evidence that determines the verdict.
For a reported fix, replay the original failure and report what changed.

**Bring material uncertainty to the human.** Lead with a clearly marked point
for attention when a gap, counterexample or credible alternative could change
the recommendation. Identify the affected claim, the observation and the check
that would settle it. Keep the conclusion provisional while a feasible check
is outstanding. When the check needs broader scope or an unavailable input,
discuss whether to investigate, defer or decide under the stated uncertainty.
For a deferral, record the case, impact and trigger in the owning document.
Revisit it on resumption or before closing the decision. Recommend a choice
once further checks are unlikely to change the trade-off.

Before each material discussion, provide a concise reading path: the relevant
repository file and section, why it matters, and the question to resolve.
In human-facing reading paths, use GitHub permalinks to the published revision.
Link to a section heading for prose, a highlighted line range for code, or the
exact Issue or PR comment for a decision. Identify unpublished material explicitly.
For line highlights in Markdown, insert `?plain=1` before the line fragment.
Proceed point by point so both peers can evaluate the decision from the same
context. Add focused external references when they contribute evidence or a
useful counterpoint; distinguish their claims from local interpretation. Avoid
unrelated reading detours or requiring the entire project history for a local
decision.

Use the owning Issue for the history of relevant discussions, decisions and
their rationale. Consolidate agreed technical outcomes in the appropriate
existing repository documents, clearly marking preliminary material and open
questions. Preserve traceability without duplicating the discussion history
across documents.

Before adding standing guidance, identify the recurring behavior the current
instructions miss. Amend the rule where it is already maintained. Keep shared
criteria in one place and specify each role's action alongside the procedure.
For domain or milestone details, use the owning document. Where agents need
that guidance from the outset, link the relevant section here and say when it
applies. Keep one-off findings in the owning Issue.

# Implementation boundary

Primitives owns its capability contracts, protocol semantics, invariants,
definitions, operations and composition. Do not implement cryptographic
algorithms or standardized encoders/decoders in this domain, regardless of how
simple they appear. Research and validate suitable libraries or runtime
facilities before selecting implementations. Reference implementation internals
are evidence to study, not code or architecture to reproduce.

Apply the [project identifier convention](README.md#project-identifier-convention) consistently when defining or referencing Primitives-owned textual domain identifiers.

# Resource scope and reuse

Choose a component's scope from its responsibility and semantic contract, not
from a required number of consumers. A cohesive, candidate-independent
capability or composition may be shared from its first concrete use; it does
not need a second consumer to prove that its contract is general. Keep a
component local when its purpose or invariants belong to a specific flow.
When a new concrete use reveals genuinely compatible semantics, promote the
local component to a shared resource and update its consumers without making
one protocol candidate impersonate another. Do not extract helpers into shared
declared steps merely to anticipate reuse. Protocol membership does not force
one execution root: policies with distinct workflows may have independent
complete flow declarations and directly reuse compatible resources, preserving
their protocol/network/policy identity. This refines the existing
evidence-driven composition guidance in the root README and canonical
architecture; it does not make cryptographic algorithms or standardized codecs
Primitives-owned implementations.

# Capability responsibility

Give each capability one specific, complete semantic responsibility. Granularity
is defined by that objective, not by a function count or a single instruction;
several internal actions may be necessary to fulfill it. Related or cohesive
work does not justify combining independently meaningful responsibilities into
one capability merely because they serve a broader result. Connect such
responsibilities through composition and retain the contracts of reused
resources. A dependency need not become a separately configurable flow step.
For material boundary choices, record the purpose, inputs, complete outcome,
invariants and why work belongs inside the capability or in composition.
Follow the agreed boundaries; unresolved material changes require joint review
rather than an executor's private interpretation of cohesion.

# Operation results and failures

Give each Primitives-owned operation a documented meaning for its return values
and failures. Boolean, nullable, object, and explicit outcome values are allowed
when their meanings are clear. Do not use an undocumented sentinel or partial
success for a failure, or alternate between return values and exceptions for
the same failure. Public capability failures use Primitives-owned PHP exceptions;
normalize provider conventions at that boundary and do not expose vendor
exception types as the domain contract.

# Material work and PIPs

Follow the current [PayCrypto.Me PIP Specification](docs/specifications/paycrypto-pip-specification-v1.0.md)
for material work. A PIP MUST originate from an Issue in the repository that
owns the work, and its `PIPxxxxx` identity MUST be derived from that Issue
number; do not allocate an independent PIP sequence. The Issue carries identity,
lifecycle, coordination and historical relationships. The PIP records the
proposal's WHAT, WHY and BOUNDARIES.

Do not begin an Execution Plan before its PIP is approved. Approval freezes the
proposal; a separate Plan is optional and is created only when execution
complexity justifies it. A Plan records HOW, ORDER and EXECUTION within the
approved boundaries and may evolve within them. Keep durable traceability from
the originating Issue through the PIP, any justified Plan, PRs and resulting
repository changes. Create additional artifacts only for a distinct justified
responsibility or when an applicable protocol requires them.

# Documentation maintenance gate

Apply this check when a PR adds or moves a document, or when evidence, milestone
status, a review conclusion or the reader's next action changes. Review and
merge outcomes can trigger it even when the code and probes are unchanged.

Start at the changed artifact. Check the Plan's current state and roadmap,
the milestone README or handoff, the docs index, the originating Issue body
and the PR description. Include the root README when its entry path changes.
For PIP-0003, start with the [Execution Plan](docs/pips/PIP-0003/EXECUTION-PLAN.md),
the affected milestone's README and the [docs index](docs/README.md).

Correct affected records in the same PR or Issue update. Align paths, stage,
exact evidence or reviewed revision, remaining limits and next action. Link to
the record that owns the detail. In indexes and handoffs, replace copied decision
histories with a link to the specific evidence or decision and the next action.
Keep the original case, revision, result and limits in the owning record.
If status documents need no edit, explain why
in the PR. Distinguish review of research, PR status, provider selection and
capability verification. Link the PR for its live status and record the merge
reference at the next milestone update.

Preserve issued reports and approved proposal revisions. For navigation repairs
in the current copy of an approved PIP, link its exact approved revision and
preserve its WHAT, WHY and BOUNDARIES.

The executor completes the check before handoff or review and runs
`python3 scripts/check-doc-links.py` (also run by CI via
`scripts/check-release.sh`). It covers current local Markdown targets and
repository `blob/main` links. Inspect changed anchors, external URLs,
revision-pinned targets and Issue/PR links separately. The independent reviewer
repeats the affected navigation and status checks against the submitted revision
and PR, and resolves discrepancies before issuing a favorable conclusion.

# Agent skills and non-versioned runtime artifacts

Project-owned skills that codify durable PayCrypto.Me engineering, governance,
or documentation practices live exclusively under `tools/skills/` (mapped in
[docs/README.md](docs/README.md#current-structure)) and require human–agent
agreement before being added. Symlinks under `.agents/skills/` are optional
discovery links and MUST target only tracked skills under `tools/skills/`,
never untracked or runtime-local files.

Do not version agent-runtime system skills, client-injected skills, skills
coupled to a specific AI client's internal orchestration APIs, or personal and
session-local agent helpers. Store and concentrate all such non-versioned
skills strictly under the repository-root `skills/system/` directory, which is
ignored via the root-anchored `/skills/system/` rule in [.gitignore](.gitignore).
Only `skills/system/` is ignored — placing files directly under `skills/`
(outside `skills/system/`) or in nested paths such as `docs/skills/system/`
leaves them untracked and scanned by `scripts/check-doc-links.py`.

Never place non-versioned skills in `tools/skills/`, `.agents/skills/`, or
ad-hoc directories outside `skills/system/`. Never force-add (`git add -f`)
anything under `skills/system/`, and never link to or depend on files under
`skills/system/` from tracked documentation, code, or scripts (clean clones and
CI do not contain them). Before staging or committing, verify that no
non-versioned skill or broken symlink is staged or left untracked outside
`skills/system/`: move agent-created local helpers into `skills/system/`, and
confirm with the human before moving or removing files whose origin or client
runtime dependency is unclear, rather than committing them or adding scattered
ignore rules.
