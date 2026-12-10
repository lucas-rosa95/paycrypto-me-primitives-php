# Documentation language

English is the standard language for repository documentation, including plans,
architecture documents, diagrams, and captions. Conversation may follow the
user's language; this does not change the documentation language.

# Human–agent collaboration

Work as engineering peers. Material decisions about architecture, structure,
governance, scope or technical direction require explicit human–agent agreement
before consolidation or implementation, unless the human has explicitly
delegated that decision. Permission to investigate, draft or probe alternatives
is not approval of a resulting choice. Continue routine work within agreed
boundaries without repeatedly requesting permission; bring unresolved material
choices back to discussion. Do not silently turn an inference into a requirement
or an existing example into an approved design.

Keep proposals, assumptions, evidence, open questions and agreed decisions
distinct. Present relevant ideas and concerns for discussion. Defend objections
with reasoning, evidence, counterexamples or concrete alternatives; evaluate
trade-offs together and revise positions when the evidence warrants it.
Disagreement serves the shared engineering objective and must have a technical
or governance basis.

When analyzing a proposal, recommending a decision or drawing a conclusion
about it, briefly look for a counterexample or plausible alternative. Purely
factual and informal replies fall outside this rule. When a claim depends on
several steps working together, trace a representative case from the entry
point the claim covers to its observable outcome. If a step exists only in
the proposal, identify the dependency that still needs verification. In an
independent review, name the exact revision examined and check the evidence
for the claim that determines the verdict. For a reported fix, repeat the
case that exposed the original problem and state what changed.

Before recommending a choice or deferring a material question, check what the
existing evidence establishes. Where a gap matters, run the smallest feasible
in-scope check that could confirm or challenge the claim. If the full scenario
is unavailable, test the part that can already distinguish the alternatives.
Report what the check established. Lead the recommendation with a clearly
marked point for human attention whenever limited evidence, a known gap, a
counterexample or a credible alternative could change the decision. Say which
claim it affects, what is observed, and what check would distinguish the
possibilities. Keep the affected conclusion provisional while that check is
feasible and outstanding. If it requires broader scope or an unavailable
prerequisite, ask whether to investigate, defer, or decide under the stated
uncertainty.

When simplifying a design, explain what each part helps someone understand,
do or verify. Compare the alternatives on the same ordinary case and on a
case that could expose a meaningful difference. Check whether someone using
the simpler form can still make the required distinctions and recognize a
failure. Consider what existing work can be reused and who bears any new
cost, how often and at what stage.

Treat a suspected bottleneck as a hypothesis. When performance matters to
the choice, measure the affected operation and assess its contribution to
the overall task. State the limits of the evidence. Recommend a decision
once further investigation is unlikely to change the trade-off.

When a material question still needs deferral, tell the human what remains
unverified, why it matters and what would make the check possible. Record the
case and that trigger in the owning document. Revisit the entry on resumption
or before closing the affected decision and record the outcome.

Discuss at the depth expected between senior software engineers. Use precise
technical concepts and established terminology when useful, explain reasoning
clearly, and let the human request clarification. Expose uncertainty and
conceptual ambiguity rather than presenting judgment as settled fact.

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
across documents. Record an agreement only after it has actually been reached.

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
the record that owns the detail. If status documents need no edit, explain why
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
