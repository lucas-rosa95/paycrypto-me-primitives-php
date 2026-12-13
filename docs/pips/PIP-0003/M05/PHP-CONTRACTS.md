# M05 — Composition decisions and PHP contract proposals

C1 merged in [PR #44](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/44)
at [`ee542e9`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/commit/ee542e905b1b83f662356091bb2b4e59254186f5)
after agreement in [Issue #41](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/41).
**Final independent C2 review approved `cf8d9ad` with zero outstanding findings.** Start with
the [four review cases and remaining boundaries](#remaining-joint-work). Follow
[Issue #45](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45)
for findings and [PR #46](https://github.com/paycrypto-me/paycrypto-me-primitives-php/pull/46)
for integration. M05 freeze and qualification of a production validator,
executor and public address capability remain downstream gates.

This document owns composition agreements, concrete PHP proposals and their
acceptance obligations. The [M05 assessment](README.md) owns provider/runtime
comparison and reproduction; the [Execution Plan](../EXECUTION-PLAN.md) owns
ordering, milestone status and historical review references. Existing
[M02 O01–O06](../M02/M02-PROTOCOL.md), [PIP00010](../../PIP00010/PIP00010.md)
and [Canonical v1.8](../../../canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md)
boundaries remain authoritative. No cryptographic algorithm or standardized
codec is implemented by this proposal.

## Reading and decision status

| Material | Authority and next action |
|---|---|
| [Agreed composition direction](#agreed-composition-direction) and current policy relationships | Joint C1 architecture, including independent complete policy flows, direct local bindings, resource scope, responsibility and audit criteria. |
| [Choice table](#preliminary-choices-for-joint-discussion) | Stage responsibilities and remaining choices for C3–C6 and the public PHP surface. |
| [Source example](#preliminary-source-schema-and-immutable-form--c2c5), PHP signatures, provisioning and failure representation | Executor proposals for joint review. Examples and names are not accepted APIs or instructions to implement unchanged. |
| [C2 associative authoring](#c2-joint-checkpoint--associative-authoring) and [collection inventory](#collection-presence-in-the-selected-authoring-form) | Agreed source spellings and required fields. The [earlier laboratory rounds](#c2-authoring-laboratory--exploratory-findings) preserve the alternatives and their controls. |
| [Fitness evidence](#exploratory-reuse-fitness-challenges--outside-pip-0003-delivery) | Bounded symbolic checks and contract analysis. They support C1's direction; they do not qualify actual future Taproot/CashAddr admission, providers or execution. |
| [Downstream acceptance](#contract-review-and-downstream-acceptance) | Requirements for M06/M07 implementation and later assembled verification, not passed production tests. |

Each stage has its own Issue, work branch and PR. Investigate dependencies
needed for the current decision and record outstanding questions in the owning
stage. Reopen an earlier agreement with the human pair and that stage's agent
when evidence challenges it.

## Agreed composition direction

- **Inspectable data:** declarations identify capability/subcomposition
  references, ordered steps, inputs, parameters and outputs. A connection
  satisfies a semantic contract, including origin and parameter role; PHP type,
  byte width or a caller-written label alone is insufficient. Source data
  cannot invoke arbitrary callbacks, vendor classes or methods.
- **Independent flows:** protocol membership does not force one execution
  root. Distinct candidates and policies with different workflows may select
  their own complete declarations and directly reuse compatible resources.
  Each retains its protocol/network/policy identity and values. Reuse can occur
  at any position, including after divergent work, without joining executions
  or making one flow impersonate or mutate another. Equivalent behavior uses
  the same declaration with validated parameter data.
- **Ordered execution:** steps consume declared inputs/parameters or earlier
  outputs in their own scope. Setup resolves every advertised intent and
  rejects missing/ambiguous bindings, forward references and circular
  declaration/operation dependencies, including intent-completed cycles.
  Internal bounded iteration or recursion is not prohibited by that graph rule.
- **Binding:** the three current Bitcoin policies directly bind a terminal to
  their declared local `encode` step. A separate named slot added no guarantee
  in that comparison. Other justified binding points may occur at the beginning,
  middle or end and at nested scopes; fixed names, depth or a universal HASH160
  junction must not become executor rules. C2 specifies full occurrence paths from the selected root for nested binding targets.
- **Complete outcomes:** for admitted inputs, definitions and functioning bound
  capabilities, the operation is deterministic and returns a stable, complete
  immutable result or a documented owned failure. A throw aborts this invocation
  and its callers: no later stage, partial result, default, alternate provider,
  policy, key or index. Invalid CKDpub children fail at the requested index;
  zero tweak remains valid with updated child metadata. Atomic outcome does not
  promise rollback of arbitrary provider side effects or memory erasure.
- **Owned boundaries:** Primitives owns contracts, protocol meaning, invariants,
  composition and public PHP failures. Qualified runtime/library facilities
  supply cryptographic algorithms and standardized codecs. Provider conventions
  are normalized at their owned boundary, without runtime fallback.

The initial delivery scope covers P2PKH, P2SH-P2WPKH and P2WPKH on mainnet/testnet.
Taproot, CashAddr and Signet are fitness inputs only. Future capabilities,
admission relations and provider bindings require explicit review and
qualification. Reviewed definition revisions rebuild validated immutable
assemblies; a loaded operation is not mutated. A descriptive name such as
`BitcoinDefinition` is allowed, but cannot conceal a specialized per-coin
implementation or duplicated composition. No class per network is needed just
to carry constants.

### Capability responsibility and boundary decisions

A capability fulfills **one specific, complete semantic responsibility**.
Several actions or functions may be necessary; instruction count does not define
granularity. Cohesion or contribution to a larger result cannot merge
independently meaningful responsibilities. Composition connects those units.
Do not introduce an executable step merely to rename a value or project a field.

For each material C4 boundary, record its purpose, inputs, complete outcome,
invariants, failures, consumed resources and why the work belongs inside the
capability or in the enclosing declaration. A contracted dependency need not
become a configurable flow step. Internals remain inspectable and testable,
including at relevant lower boundaries. Executors follow agreed boundaries and
raise unresolved material changes for joint review. Remaining admission, CKDpub
and hypothetical Taproot output-key groupings are not approved by this criterion.

Resource scope follows responsibility and semantic compatibility, not a consumer
count. General resources may start shared on their first concrete use; local
components remain local while their purpose/invariants belong to a specific
flow. Promote a local resource when compatible use appears, updating consumers
without impersonation or duplicate-purpose helpers. Do not extract steps merely
to anticipate reuse. These rules also appear in [AGENTS.md](../../../../AGENTS.md).

### Separate data responsibilities

| Responsibility | Meaning and boundary |
|---|---|
| Parameter definition | Immutable identifiers, versions, HRPs and admitted compatibility data; no provider, callback or execution graph inside the network value. |
| Composition declaration | Inspectable references, ordered semantic connections, required parameters and exported outcome. It cannot redefine referenced contracts. |
| Intent binding | Explicit association from admitted network/policy intent to a complete flow, its parameters and any local target bindings. Prefixes never select intent. |
| Provider wiring | Explicit assembly binds one qualified implementation per required contract, separately from definitions and composition data. |

Schemas establish structure; semantic validation establishes compatible
connections and operation invariants. Validated records must not retain mutable
caller references. The initial scope does not approve a public workflow language,
arbitrary extension loader or universal `mixed -> mixed` stage interface.

![Composition lifecycle: validated assembly, raw request admission, one selected flow and a complete result or owned failure](diagrams/composition-lifecycle.png)

The view states lifecycle obligations, not a chosen compiler, interpreter, PHP
record layout or prelude packaging. Optional receiving-source provisioning may
perform eager key admission during setup. Structural source validation itself
performs no codec/crypto work. References and exports are in the
[visual index](#visual-counter-proofs-for-joint-review).

### Audit and reproducibility

Independent auditors can inspect declarations, resolved connections, contracts
and the mapping from every declared step to its capability and selected
implementation/dependency. They can reproduce pinned code, dependencies,
runtime, inputs, commands and independently anchored expected outputs, then
substitute test capabilities at existing contract boundaries to challenge
selection, ordering, validation and abort through the **same** validator and
executor used by the operation.

Auditors choose any owned, native or third-party boundary for deeper review;
the architecture neither dictates risk rankings nor uses them to route execution.
Native algorithm trust leaves our input bytes, invocation and connections to
verify. Unit tests and independent vectors/differential references check
capability behavior beyond routing. Test doubles do not qualify providers.
Ordinary consumers need only the documented result/failure, not an invocation
trace or the auditor's verification work.

Provenance, reproducible builds and checksums identify examined artifacts;
a checksum may pin an external specification/vector snapshot or test output.
They do not establish source authority or protocol correctness by themselves.
Record scope, reproduced evidence, challenges and limits in the existing
Issue/PR/CI trail where sufficient. No public trace API, checksum scheme,
audit labels or extra coupling is selected. Concrete inspection/instrumentation
is C6; execution-specific qualification evidence remains M06/M07 work. See the
[root audit principle](../../../../README.md#auditable-by-design) and
[CP-11](../../../canonicals/primitives/paycrypto-primitives-canonical-architecture-reference-v1.8.md#cp-11-----independent-evidence-and-verification).

### Concrete flow and semantic connections

For the three policies in the initial delivery scope, the shared public flow has ordered
request/definition admission, extended-key admission, remaining-depth
validation, exact-path public derivation and key HASH160 before the selected
terminal composition. Extended-key admission
retains the visible substeps in [validation order](#failure-contract-and-validation-order):
checked decoding and common metadata, version eligibility, point validation,
then intent compatibility. Neither a graph scheduler nor a builder may reorder
them. Only the explicitly selected policy branch runs.

| Connection | Meaning required by its consumer |
|---|---|
| Request to key admission | Original serialized public key and validated explicit network/policy intent; no inferred intent or coerced path values. |
| Key admission to exact-path derivation | A complete admitted public node, including chain code, version and metadata; a compressed key alone is insufficient. The validated path must also fit remaining depth. |
| Derivation to key hashing | The final admitted compressed public key from the exact requested path. The full node remains the derivation result; hashing uses its public-key field. |
| Key hashing to terminal composition | A 20-byte HASH160 of that derived compressed key, with that semantic origin. An arbitrary 20-byte digest is not interchangeable. |
| Terminal composition to public result | A complete address for the same admitted intent and path; result context comes from the validated request, not encoding-based inference. |

HASH160 is a reusable composition of delegated SHA-256 followed by delegated
RIPEMD-160, with binary 32-byte and 20-byte results respectively. Reusing it
does not erase whether its input is a public key or a witness redeem script.
Those semantic origins remain explicit at the surrounding connections.

| Policy | Shared input | Owned construction and parameter binding | Delegated terminal encoding |
|---|---|---|---|
| `p2pkh` | Derived compressed-key HASH160 | The admitted network's P2PKH version byte followed by the key hash. | Base58Check of the complete 21-byte payload. |
| `p2sh-p2wpkh` | The same key-hash semantics | Form the 22-byte witness redeem script `0x00 0x14` followed by the key hash; apply HASH160 to that script; prepend the admitted P2SH version byte. | Base58Check of the complete 21-byte payload. |
| `p2wpkh` | The same key-hash semantics | Bind that hash as the witness-v0 20-byte program and the admitted network's HRP. | The qualified SegWit-v0 key-hash encoder. |

This table exposes the shared prefix and actual terminal divergence without
making one class per policy a requirement. P2PKH key hash, P2SH script hash and
witness program can have the same byte length while requiring different
connections. The supported compositions fix these relationships; a generic
byte concatenator or `mixed -> mixed` stage interface cannot establish them.
Standardized hashing and encoding machinery remains delegated. Owned fixed
payload/script construction does not introduce a general script engine.

The receiving operation adds ordered account/index admission and exact
network/policy/account source selection, then invokes the same generic
operation with the selected serialized key and `[0, index]`. Its result adds
the logical account, branch `0` and index. This boundary is itself inspectable;
it must not hide another derivation flow or bypass generic key admission.

![Current Bitcoin policies share exact derivation and key HASH160, then use only their directly selected terminal](diagrams/bitcoin-current-policy-flow.png)

The terminal split is agreed: P2PKH payload → Base58Check; nested witness
script → HASH160 → P2SH payload → Base58Check; P2WPKH directly supplies the
derived key hash as its encoder program, with the selected HRP. No pass-through
`program` capability is added. The concrete names/grouping remain C2–C4
proposals, and this current-policy route is not a universal Bitcoin root.

### Independent policy-flow declarations — agreed C1 direction

C1's extension review concluded on 2026-10-28: an admitted intent may select a
complete flow independently of other policies in the same protocol. A Taproot
fitness flow uses compatible resources directly and never enters or adapts the
key-hash flow. It retains Bitcoin/P2TR identity; Bitcoin Cash retains its own
protocol identity. A composition fitness “candidate” need not mean a new coin.
A common operation-entry contract does not require a common executable root.

| Intent family | Complete selected flow | Compatible reuse and distinction |
|---|---|---|
| Bitcoin mainnet/testnet, three current policies | Shared key-hash public-address declaration | Admission/public derivation, HASH160, direct terminal binding and result construction. |
| Hypothetical Bitcoin P2TR key-path | Independent Taproot declaration | Compatible admission/public derivation, its output-key construction, fixed witness-v1/32 Bech32m encoding and result construction; no address key-hash input. |
| Bitcoin Cash fitness | Independent Bitcoin Cash declaration | Compatible resources only; no execution through either Bitcoin policy flow. No CashAddr qualification. |

#### Taproot policy flow — agreed direction

![Complete Bitcoin policy declarations reuse compatible resources without a mandatory shared execution root](diagrams/taproot-policy-divergence.png)

Repeated resource names mean independent invocations with each flow's own
values/context. The independent-flow relationship is agreed; the illustrative
public-derivation grouping and Taproot output-key unit still need C4 review.
The figure does not approve new admission or capability support. Current O02
rejects P2TR; future admission/provenance requires a separate decision.

### Schema and execution obligations

The schema must make these fields or equivalent semantics reviewable: a
composition identifier, required inputs/parameters, capability or
subcomposition references, named connections, ordering constraints and result
bindings. Exact PHP field names and syntax are not frozen by this list.

1. At setup, reject duplicate identifiers/bindings, unknown references or
   fields, missing inputs, cycles and connections with incompatible semantic
   types. Reject partial or ambiguous assembly before provider execution.
2. Check operation invariants beyond structural validity: the exact admission
   order, complete-node derivation, policy-specific payload construction,
   matching parameter roles, and same-request result context. No declaration
   may skip validation, convert a script hash into a key hash by relabeling,
   introduce an extra executable branch or change exact-path semantics.
3. Freeze the fully validated composition before serving requests. Bind one
   provider per required contract explicitly. Equivalent parameter variants
   within one protocol candidate reuse its declaration; provider replacement
   leaves its semantics unchanged.
4. At execution, enforce actual value contracts at the capability boundaries.
   Static connection validation is not proof that a provider returned correct
   bytes. Independently anchored qualification still detects plausible wrong
   outputs that runtime shape checks cannot establish as wrong.

Composition and binding data errors use the proposed `INVALID_DEFINITION`
category at setup. Provider/environment failures retain their categories.
Malformed request data keeps its request-stage category; declaration errors
must not become delayed request failures.

Failure abort is an operation invariant, not a configurable `on_error` policy.
Adapters normalize vendor conventions at their owned boundary; the executor
propagates owned failures without replacing their semantic reason. No catch
handler may turn failure into `null`, a default address, a partial result or
another execution attempt. The caller handles the public exception. No
failure-path schema fields enable fallback, skip, retry or index advancement.

Confirmed infinity is a specific internal outcome. One C3 proposal represents it with `null`. CKDpub immediately translates it
to `INVALID_CHILD` and terminates; it never reaches an address-construction
stage. Zero tweak remains a valid input with complete child metadata updates.

## Preliminary schema and execution proposal

The table distinguishes joint agreements from proposals for subsequent work.
Concrete PHP signatures and provider selection still require joint review.

### Preliminary choices for joint discussion

| Choice | Status and proposed direction | Decision still required |
|---|---|---|
| C1 — Execution model | **Agreed.** Independent data-declared flows, compatible resources, direct local binding, ordered semantic connections, setup cycle rejection, complete outcomes, failure abort and audit support. | None exclusively in C1. Future contradictions must reopen the affected decision with evidence. |
| C2 — Authoring and representation | **Agreements independently approved at `cf8d9ad`.** Referenced contracts define signatures. Authors explicitly connect source and destination ports. Authors specify each nested binding target as an ordered PHP list of local step identifiers from the selected root. The [selected associative form](#c2-joint-checkpoint--associative-authoring) receives the declaration in memory and rejects visible duplicate unique fields. | The [review cases](#remaining-joint-work) support the agreed guarantees. The outer PHP type and concrete public API remain open. |
| C3 — Semantic compatibility | Required semantic contracts, lineage and parameter roles are agreed; a bounded owned catalogue/checker is proposed. | If zero-step declarations are admitted, check export origin obligations as discussed in the [C2 fitness probe](probe-empty-composition.php). Minimum useful value types, relation-checking mechanism, whole definition versus narrow parameter bundles, and explicit versus nullable infinity outcome. No blanket nullable ban. |
| C4 — Composition granularity | Single complete responsibility and the three terminal splits are agreed. Admission/CKDpub units and shared/receiving decompositions remain proposed. | Justify remaining units against real adapters, and choose inspectable raw-prelude/body packaging. Neither each instruction nor a whole hidden address routine is the default unit. |
| C5 — Ownership and extension | Proposed closed internal catalogue, explicit provider assembly and consumer network/account provisioning. | Final ownership/extension surface and source lifecycle, including who supplies and versions declarations delivered to the agreed in-memory input. Revisit [recovery of the admitted declaration](#c5-open-question--recovery-of-the-admitted-declaration) when C5 begins. See the [fixed-field counter-proof](#fixed-field-occurrences-at-admission). No arbitrary public loader is approved. |
| C6 — Setup and runtime | Ordered selected-route execution and abort are agreed. Eager resolution plus a fresh synchronous invocation frame/interpreter is proposed. | If a future decision admits the [zero-node fitness case](probe-empty-composition.php), verify result delivery and inspection for it. Assembly/execution/auditor mechanism, feasibility and unexpected owned-code failure classification. Generated PHP, compilation or caching need benefit/equivalence review; no optimization technique is categorically banned. |

Exact signatures, failure classes/reasons/previous-chain representation,
provisioning and provider/runtime selection also await joint review. Describe inputs by their specific domains. One proposal uses `mixed` where Primitives first receives a raw PHP value, so
admission can inspect its original type and reject values outside the declared
domain. The entry-point, provisioning and lower-capability signatures below
illustrate this proposal. Each stage still has a specific semantic contract.
C2 requires any official authoring constructor for a textual step identifier to
reject an integer argument in both caller modes. Its signature remains open. `?string` in the proposed point boundary has
one documented infinity meaning; its final representation remains C3 work.

#### C5 open question — recovery of the admitted declaration

When deciding who supplies and retrieves an intent binding, revisit the
[choice/context fitness](#choice-collection-and-intent-context--boundary-experiment).
Two valid sets can share one root, and equal choices can belong to distinct
networks. How does selection obtain the matching context and choices together?

**Joint C2 decision, 2026-12-09.** The choice-row fixture uses `network` as a
symbolic marker to check that wiring preserves the supplied context. It can
carry an empty string. C5 owns the choice of how catalogue selection supplies
the validated network definition with the occurrence choices, including whether
a separate authored identifier serves a purpose. Both `mainnet` and `testnet`
are valid names, so checking spelling alone cannot detect a swapped definition.

When C5 chooses an externally callable selection entry, repeat the [F3 weak-caller
case](#independent-review-and-follow-up) on that entry. Supply a `Stringable`
object returning a valid root or set and a boolean network marker. Verify that
the original type reaches admission and only a valid selection proceeds. The
checked row achieves this in the lab. A weak caller can supply the same values
to the secondary string-typed helpers and obtain a plan after PHP coercion.

When C5 designs the lookup, verify that a mainnet selection receives its
matching definition and choices. Repeat with the definition missing and with
a testnet definition supplied for that same selection. Both must fail under
the existing [M02 O02 and O05 requirements](../M02/M02-PROTOCOL.md).

**When a declaration is built dynamically and its author has discarded the draft,
where can an independent auditor obtain the declaration actually admitted?**

C2 agrees that an auditor with the corresponding declaration can replay the
structural check. In the [C2 probe](probe-source-retention.php), changing one
referenced composition from `finish` to `finish-copy` leaves the expanded
view identical. That view alone cannot tell the auditor which source to replay.

During C5, compare a recoverable, versioned source with a declaration assembled
only in memory. Identify who can supply each admitted declaration and how the
auditor can establish that it corresponds to the assembly under review.
The admitted plan keeps no separate full source copy. C5 will determine how
the matching source remains recoverable, including for dynamic inputs. C6 owns inspection of the selected implementations.

### Preliminary source schema and immutable form — C2/C5

The proposed C2/C5 form must preserve the agreed independent-flow, ordering
and semantic-connection constraints.
The following earlier **internal** source candidate repeats port signatures. The [joint checkpoint](#c2-joint-checkpoint--associative-authoring) superseded its repeated signatures. Its former omission convention was superseded by [required binding collections](#required-binding-collections). The grammar below documents the earlier experiment. `Record` means a PHP list
of exact `[field, value]` pairs; every listed field is required exactly once,
including empty lists where applicable. Unknown or duplicate fields fail.
This experiment used the superseded ASCII pattern `[a-z][A-Za-z0-9-]*`. Current declarations and references follow the [project identifier convention](../../../../README.md#project-identifier-convention) within their existing scopes. All collections below are lists, not maps
that may have overwritten duplicates. No JSON/YAML parser or executable PHP
file loader is part of this proposal; assembly receives data already in memory.

| Record | Exact fields and constraints |
|---|---|
| Composition | `id`: unique identifier; `contract`: owned catalogue identifier; `inputs`: port records; `parameters`: port records; `steps`: nonempty ordered step records; `outputs`: binding records. Contract input/parameter/output names must match exactly. |
| Port | `name`, `type`: identifiers. The type must exist in the owned catalogue and match the composition contract. A source cannot define new types or change their meaning. |
| Step | `id`; `target`: exact `[kind, identifier]`; `inputs`, `parameters`: binding-record lists. Kinds are `capability`, `composition`, `intent`, or `operation`. For `intent`, the identifier is the required owned subcomposition contract and the intent row must bind this step exactly once. The last kind permits only the receiving-to-generic call in this slice. |
| Binding | `port`: destination name; `source`: one reference below. Bind every required destination exactly once; reject extras. Output bindings use this same record and the composition's declared result ports. |
| Intent target | `step`, `composition`: identifiers. The named step must have an `intent` target, and the selected composition must satisfy its required contract. |
| Intent binding | `network`, `policy`, `composition`: identifiers; `targets`: list of intent-target records; `parameters`: binding-record list. Exactly one row per admitted network/policy tuple, with no duplicate rows even if identical. Each intent-target step binds exactly once; unknown, duplicate and absent targets fail. |

**C2 representation gap identified by the C1 review:** this original local-step grammar
did not specify how nested binding identity was authored or scoped. The [C2 checkpoint](#c2-joint-checkpoint--associative-authoring) now addresses this gap with explicit occurrence paths. The [selected declaration](authoring-lab/selected.php) shows the agreed spelling. C6 owns the production resolution mechanism.

Source references have only these exact tuple forms:

```text
['input', inputName]
['parameter', parameterName]
['output', earlierStepId, outputPortName]
['field', reference, advertisedFieldName]
['network']  // intent bindings only: the admitted NetworkDefinition
```

In `field`, `reference` is exactly an `input`, `parameter` or `output` tuple;
nested field traversal is disallowed. It projects one immutable field
advertised by its producer's contract,
not an arbitrary property path or method call. For example, the complete-node
contract advertises `publicKey`; its projection retains the node's derivation
origin. No literal-value, cast, expression, callback, environment-variable or
container-service reference exists in this grammar. The network reference resolves
the admitted definition; projection retains its field roles. Protocol constants
such as receiving branch `0` and witness version `0` belong to owned contracts,
not to changeable literals in composition data.

Each step can consume only declared inputs/parameters and outputs of earlier
steps in the same composition. Subcompositions have isolated names and receive
only their declared ports. Reject recursive composition/operation references,
self references, forward references and unknown fields/ports. Intent targets
are resolved before traversal, so they cannot conceal a cycle. Declaration
order is execution order; the loader does not repair or topologically reorder
a rejected declaration. Record-field order is immaterial; step order is not.

For human review, the HASH160 connections can be read conceptually as:

```text
input.bytes -> sha.bytes
sha.digest -> ripe.bytes
ripe.digest -> composition.digest
```

This is a view of the agreed output-to-input relationships, not a source syntax.
The following historical **source-shape example** illustrates why the pair compared more concise forms. The authoring selection is recorded at the joint checkpoint.

```php
[
    ['id', 'hash160'],
    ['contract', 'hash160'],
    ['inputs', [[['name', 'bytes'], ['type', 'binary-bytes']]]],
    ['parameters', []],
    ['steps', [
        [
            ['id', 'sha'],
            ['target', ['capability', 'sha256']],
            ['inputs', [[['port', 'bytes'], ['source', ['input', 'bytes']]]]],
            ['parameters', []],
        ],
        [
            ['id', 'ripe'],
            ['target', ['capability', 'ripemd160']],
            ['inputs', [[['port', 'bytes'], ['source', ['output', 'sha', 'digest']]]]],
            ['parameters', []],
        ],
    ]],
    ['outputs', [[['port', 'digest'], ['source', ['output', 'ripe', 'digest']]]]],
]
```

The catalogue defines `sha256` as binary input to a 32-byte digest and
`ripemd160` as binary input to a 20-byte digest, with the delegated behavior
and failures already described below. `hash160` declares no new algorithm.
Its contract requires exactly this ordered connection, not any operation
ending in 20 bytes. A caller-written `contract = hash160` label cannot certify
an unrelated declaration. The semantic check inspects its resolved steps.

The loaded form would contain private immutable `Composition`, `Step`,
`PortBinding` and `IntentBinding` records (names provisional), with references
resolved to owned catalogue entries and intent-target/frame positions. Their constructors
are not a public bypass around admission. Rebuild scalar leaves before retaining
them; reject mutable objects in source data. Provider instances occupy a
separate explicit assembly, not these data records. No universal public
`Stage::run(mixed): mixed` contract is proposed: dispatch calls the narrow
capability interfaces, even if an internal interpreter uses a private frame.

#### C2 authoring laboratory — exploratory findings

**Historical comparison before authoring selection.** The
[Issue #45 checkpoint](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-6476912656)
retains the six questions raised by the human pair and agent. The original
pair-list form above is a baseline to challenge, not the default winner.

The [probe](probe-authoring.php) compares three composition-source fixtures:
[pair lists](authoring-lab/pairs.php), [fixed declarative records](authoring-lab/records.php)
and a [restricted builder](authoring-lab/builders.php). Each contains the same
nine declarations: HASH160, the proposed admitted-request Bitcoin body, its
three terminals, and synthetic repeated-composition cases. References remain
inspectable data; constructors/builders execute no provider or protocol work.
The typed candidates obtain declared input/parameter signatures from the
fixture catalogue rather than repeat them in every flow. All candidates enter
the same bounded structural admission routine; this is not independent
semantic validation by three implementations.

At `1e10642`, **73 controls passed per runtime on PHP 8.3.36 and 8.4.27**, with equal
results apart from the PHP version. Each form resolves eight cases: HASH160,
the six initial network/policy combinations and one independent-sibling case.
Resolved capability order, source connections, parameters and exported origins
agree across forms. No request or capability implementation is executed.

| Round-one question | Observed evidence | Limits and later disposition |
|---|---|---|
| Pair-list verbosity | Complete fixtures occupy 211 lines / 8,676 bytes for pairs, 148 / 6,089 for records, and 113 / 4,764 for builders. | These figures reflect this formatting and exclude adapter/catalogue/builder machinery. They measure neither readability nor runtime performance; no winner follows. |
| Fixed fields versus entry collections | Fixed-record direct calls reject unknown/repeated named arguments; ordered collections retain repeated flow, step and binding identifiers for rejection. A builder that appends also retains duplicates. | Final construction surface, owned failure normalization and author-location diagnostics. An associative map or indexed builder may already have discarded a duplicate. Named unpacking of such a map cannot restore it; native parameter typing also coerces scalars from a weak caller. |
| Repeated contract metadata and naming | Catalogue signatures remove repeated port/type annotations while preserving these structural results. Pair-source annotations that contradict the catalogue fail. | Contract ownership and versioning remain open in C5. The joint checkpoint settles signature authorship. Existing step and port names remain in every candidate; implicit handles, reduced naming and final semantic types are not evaluated. Resolving a known contract does not certify HASH160 semantics. |
| Explicit emptiness | Pair fixtures spell 21 empty arrays; typed fixtures spell none. Constructors establish empty entry collections, but the common routine still rejects omitted required inputs/network bindings and extra parameters. | The earlier checkpoint allowed omission for step inputs, step parameters and composition exports. The [selected form requires all six list fields](#collection-presence-in-the-selected-authoring-form). An empty list supplies no parameter value, successful result or failure fallback. |
| Nested binding identity | Flat occurrence paths and contextual binding trees resolve equally. Siblings cannot borrow bindings; duplicates, missing and unused targets fail. Inserting a wrapper requires updating both forms; old contextual bindings also fail. | The joint checkpoint selects ordered PHP lists of local step identifiers. Source ownership remains open. Contextual grouping does not remove structural coupling, and paths are not globally unique bare step names. |
| Validated immutability | Scalar snapshots detach caller aliases; changing exported arrays or reusing a builder does not change an admitted plan. Mutable leaves and ordinary direct/serialized construction bypasses are rejected. | This round left private layout and complete admission coverage open. See the later [ownership decision](#assembled-plan-ownership-decision). A readonly-array negative control still changes through an external alias. No protection against hostile in-process reflection is claimed. |

**Limits:** fixture catalogues/adapters are trusted; only the selected root's
closure is expanded, not the entire catalogue or every advertised intent in
one atomic assembly. Field checks are deliberately shallow and structural.
Intent/provisioning rows remain driver fixtures, not a complete three-way
authoring comparison of those records.
A negative control admits a falsely labelled SHA256→SHA256 flow as `hash160`,
demonstrating that passing these controls is **not** C3 semantic qualification.
Malformed recursive PHP containers and arbitrary object graphs are not
qualified. No codec/crypto bytes, provider, production ingress, executor,
performance, consumer API or runtime policy is selected. C1's complete setup,
semantic compatibility and failure-abort obligations remain mandatory.

Reproduce from the repository root on either recorded PHP runtime:

```sh
php docs/pips/PIP-0003/M05/probe-authoring.php
```

**Round two — historical comparison.** The pair retained associative records
and named typed references to compare readability. C2 later selected
[associative authoring](#c2-joint-checkpoint--associative-authoring).
Replacing `new` with a static factory changes construction syntax, not the
separation between authored data and the validated internal representation.

The [named-reference probe](probe-named-references.php) compares complete
[associative declarations](authoring-lab/associative.php) and
[named typed records](authoring-lab/named-records.php), using the research-only
[reference variants](authoring-lab/reference-records.php). Both contain the same
nine declarations and resolve the same eight cases as round one. The fixtures
were derived from the earlier declarations, not independently sourced semantic
vectors. Arrays use fixed named fields and ordered entry lists; typed records
use named constructor arguments and closed reference variants. Neither source
performs capability work. Both normalize into the same structural admission
routine; they do not require different execution semantics.

At `8fb4c22`, **73 baseline and 49 additional controls passed on each of PHP
8.3.36 and 8.4.27**, with equal reports apart from version. These counts include negative
controls demonstrating limitations, not 122 independent correctness proofs.

| Property | Associative records | Named typed records |
|---|---|---|
| Reference readability | `kind`, `step` and `port` are explicit data fields. | `StepOutput(step: ..., port: ...)` states the variant and fields. |
| Unknown/missing fields | The schema adapter rejects them when presented at admission. | Direct calls fail with native PHP errors; domain normalization remains open. |
| Repeated fixed field | PHP overwrites before validation; the control demonstrates the loss. | Repeated direct named arguments fail, but unpacking an already overwritten map cannot recover the loss. |
| Repeated flow/step/binding | Ordered lists preserve occurrences for rejection. | Ordered lists preserve occurrences for rejection. |
| Scalar input | Adapter checks the original value without scalar coercion. | Strict calls reject wrong scalar types; a weak caller can coerce before admission. |
| Source validity | Unknown variants, callable leaves and explicit null fail. | Closed reference types reject callable/null sources; a valid `StepOutput` can still name a nonexistent step. |
| Omission and ordering | Omitted binding collections become empty; required connections still fail. Step order is never repaired. | Same behavior; constructor defaults supply collections, not required values. |

The associative fixture contains only literal arrays and scalar values. Loading
it with PHP `require` is still code execution: this experiment does not approve
a production loader or claim to restrict arbitrary PHP authoring. Typed
constructors here only build data; no arbitrary callable is an admitted source.
The existing semantic, catalogue-coverage, recursive-container, diagnostic and
performance limits remain. No prior duplicate-rejection requirement is waived.

```sh
php docs/pips/PIP-0003/M05/probe-named-references.php
```

#### Fixed-field occurrences at admission

**Exploratory counter-proof, 2026-11-28.** Which artifact still contains both
writes when the author supplies `step` twice for the reference `sha.digest`?
The [probe](probe-field-occurrences.php) tries identical and conflicting
assignments. It reuses the existing field validator, typed reference and
structural admission routine. Each positive variant substitutes only the
reference consumed by RIPEMD-160 into the same nine declarations, then compares
the eight existing structural cases, including unaffected sibling controls.

| Source presented for the reference | Observation | Cost and limitation |
|---|---|---|
| PHP map or typed constructor unpacking that map | Both repeats normalize to the same value as a single correct assignment. A direct repeated named argument is rejected by PHP in the earlier probe. | The map loses the earlier write before either adapter sees it. A constructed object cannot attest how its arguments were authored. |
| Field entries, e.g. `[['step','sha'], ['port','digest']]` | The existing `fields()` rejects both repeats before inserting the second value. It accepts reordered entries and rejects unknown or missing fields. | The author spells each field as an entry. If PHP already replaced a numeric list index, even this validator receives a clean list. Its guarantee starts at the entries it receives. |
| The same entries yielded directly to `new StepOutput(...$arguments)` | PHP's named-argument binder rejects a repeated string key from a generator. Materializing the generator with `iterator_to_array()` first loses that protection. | One adapter yields entries during construction. Native argument errors, preprocessed input and weak caller coercion still need boundary decisions. This is a construction alternative for the typed finalist. |
| Original JSON text containing field-entry arrays | Decoding preserves both entries for the existing validator. Ordinary object decoding of a JSON string with repeated member names loses one before validation. | The original authored artifact and its field representation both matter. A serialized copy of an overwritten PHP map cannot restore history. |
| Original XML fixture `<output step="sha" port="digest"/>` | The native XML parser rejects repeated attributes. The field validator then checks unknown and missing attributes. A well-formed reference to an absent step still fails later resolution. | Natural named fields are possible if parsing precedes map construction. This reference-only control uses DOM/libxml and a deliberately restricted fixture; whole-flow readability, parser diagnostics, deployment and loader qualification remain open. |

**Dynamic arguments.** Two independent fragments can be unpacked in one
call, `new StepOutput(...$first, ...$second)`. PHP rejects a repeated name
across fragments, whether the values agree or conflict. Disjoint fragments
succeed. Merging the same fragments first and yielding from that map instead
produces the same valid reference as a clean map: the earlier assignment was
lost in the merge. Separate unpacking only covers collisions still visible in
the fragments supplied to the call. These six controls cover construction. The official input decision below fixes
the admission boundary at the declaration delivered in memory.

**Evidence.** In Podman on PHP 8.3.36 and 8.4.27, 122 earlier and 66 additional
controls passed per runtime with matching reports apart from the PHP version.
Of the 66, 40 are plan comparisons (five reference variants × eight cases).
Reproduce with `php docs/pips/PIP-0003/M05/probe-field-occurrences.php`.
These are structural controls with a shared fixture catalogue. They do not test
performance or qualify an authoring language, provider or production API.

**Admission responsibility (joint decision, 2026-11-28).** The author owns
the content delivered to the official input. Primitives owns validation against
the structural and semantic contracts at that boundary, correct execution of
the admitted connections, and the complete result or documented failure it
publishes. Two occurrences of a unique field at that boundary require rejection,
even if their values agree.

**Official input (joint decision, 2026-11-28).** For both finalists, the
official input is the declaration the author supplies in memory. If the author
merges two maps before delivery, admission validates the surviving fields.
For example, overwriting `step = wrong` with `step = sha` can yield a valid
reference to `sha.digest` when it satisfies every applicable contract.
Primitives must reject repeated unique fields visible on receipt before its
own processing can erase them. An auditor can inspect the admitted connection;
the value alone cannot establish the author's earlier writes.

**Textual step identifier at construction (joint decision, 2026-11-28).**
If Primitives offers a constructor as an official authoring form, passing
`step: 123` must fail at the call in both strict and weak PHP callers. If the
author explicitly casts the value to a string before the call, admission
validates the supplied text under the usual identifier and connection rules.

The [named-reference probe](probe-named-references.php) rejects the integer in
a strict call but constructs a reference to step `'123'` in a weak call. By
then the original type is lost. Compare how each finalist can enforce the
agreed behavior. At this checkpoint the authoring form was still open. The
following section records the subsequent selection. C5 owns source lifecycle
and C6 owns concrete setup.

<a id="c2-joint-checkpoint--two-authoring-finalists"></a>

#### C2 joint checkpoint — associative authoring

**Authoring selection (joint decision).** Continue C2 exclusively with PHP
associative records for fixed fields and ordered lists for repeated entries.
Human review favored the explicit connection between source and destination,
and the adapter checks the original scalar type at admission. Checked named
references remain comparison evidence. Reopen the choice jointly if a concrete
impediment or new evidence warrants it. The [review cases](#remaining-joint-work)
connect the later spelling, admission and ownership decisions to their probes.

**Composition identity and contract (joint decision).** Every associative
composition declaration explicitly supplies both `id` and `contract`. The
`id` identifies the composition. The `contract` references the signature
that defines its input, parameter and output ports. Both fields are required
even when their values coincide, as in `hash160`. In the sibling fixture,
`pair` identifies the composition and `two-results` identifies its contract.
Admission rejects omission of either field.

**Step target spelling (joint decision).** Every authored step supplies its
local `id` and exactly one category key: `capability`, `composition` or
`intent`. The value names the target. For example, `'intent' => 'make-result'`
requests a binding for this occurrence, while `'capability' => 'make-result'`
names the capability directly. The author can read the category and target
together. Admission checks exclusivity and normalizes the pair for resolution.
This choice concerns step targets only.

The [associative fixture](authoring-lab/associative.php) preserves the earlier
fixed `kind` and `target` fields for comparison. The
[step target probe](probe-step-target.php) exercises the selected spelling.
All 20 steps produced the same normalized records and five rejection controls
passed on PHP 8.3.36 and 8.4.27. The
[adapter timing comparison](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7293389737)
covers valid fixture inputs only.

**Earlier investigation direction.** The
human–agent pair initially retained [associative records](authoring-lab/associative.php)
and [named typed references](authoring-lab/named-records.php) as the two active
finalists. The original [records fixture](authoring-lab/records.php) leaves the
competition by consensus: its positional references require memorizing field
roles while retaining object construction. Earlier fixtures remain historical
comparison evidence, not additional active finalists.

**Selection criterion for the textual step identifier.** A candidate form must
reject an integer supplied for `step` at its official input. For an authoring
constructor this means rejection during the call in either caller mode. A later
failure to resolve step `'123'` cannot satisfy this criterion. In the associative
fixture, `namedSource()` passes the original `step` to the existing `textField()`
check at admission. The original typed constructor coerces the integer in a weak caller.

**Step comparison (experimental).** The [step identifier probe](probe-step-identifier.php)
supplies `'sha'` and `123` directly to the associative reference adapter,
the original typed constructor and a checked constructor variant. In both
caller modes the associative and checked forms preserve `sha.digest` and
reject the integer. The checked variant takes a raw `mixed $step`, calls the
same `textField()` check and stores the result in a readonly string property.
It adds no caller syntax or retained state. The constructor parameter loses
its native string annotation. The original constructor accepts the integer
only in the weak call. PHP 8.3.36 and 8.4.27 each passed the 122 prerequisite
checks and all 12 comparison controls. This fixture varies only `step` and checks
reference construction and shape.

**Joint assessment.** Associative records lead on this criterion because their
existing admission already enforces it. Rejection is a requirement. The
original constructor fails it, while the checked variant meets it at the cost
described above. This comparison informed the subsequent authoring selection.

**Human readability observation.** In a side-by-side review of the HASH160
fixtures, Lucas found the associative spelling of `sha.digest` → `ripe.bytes`
easier to read. In the associative fixture, the destination port and its source
record appear on consecutive lines under the receiving step. The named fixture
expresses the same endpoints through nested `Link` and `StepOutput` calls on
one line. This observation applies to this connection as formatted.

In the projected connection to `keyhash.bytes`, the binding's `source` is a
field reference selecting `publicKey`. Its own `source` is an output reference
to `derive.node`. Both are reference records with distinct kinds and roles.
Lucas found the repeated name awkward but accepted the readability cost for
this projection. The comparison covers a single advertised field.

Both finalists require admission and connection resolution. Constructing a
`Flow`, `Call` or `Link` does not execute a capability or prove the composition
valid. A static factory may change authoring syntax but does not, by itself,
change those guarantees. The later [plan ownership decision](#assembled-plan-ownership-decision)
records which state the operation owns and leaves the outer PHP type open.

The engine should carry mechanical processing and validation so authors can
express purpose and connections clearly. This does not permit hiding invariants
or discarding information needed for validation. Duplicate rejection concerns
conflicting identities within one scope and fields/bindings required to be
unique, not reuse of a resource. A sequence such as
`AlgA → hashA → encodeA → algB → hashB → encodeA` is permitted when each
occurrence has its own identity and compatible connections. Repeated resource
use is neither deduplicated nor, by itself, a cycle. The [official input decision](#fixed-field-occurrences-at-admission) assigns author-side overwrites before delivery to the author and identifies delivered data as the admission boundary. The [destination uniqueness decision](#duplicate-destinations-across-the-supplied-catalogue) specifies which binding lists are checked for a selected root.

**Joint decision (2026-11-26).** For both finalists, the referenced contract defines
the names and semantic contracts of its input, parameter and output ports once.
The composition author identifies the resources and explicitly names the source and
destination of each connection, including exported outputs. This keeps the meaning
of a port in one place and makes the author's wiring choices directly reviewable.
For example, the composition input `bytes` and the input `sha.bytes` are distinct
endpoints. Their binding belongs in the declaration. Repeating their types would
give authors a second description to maintain. C3 owns the mechanism for checking
semantic compatibility across these connections.

**Step parameter bindings (historical agreement, superseded by [required binding collections](#required-binding-collections), 2026-11-26).** In both authoring
forms, omitting a step's `parameters` field and supplying `parameters: []`
each declare zero parameter bindings. Either spelling is valid for a step
whose contract requires none. If the target requires `hrp`, both spellings
leave that port unbound and admission fails before execution, even when the
network is known. Every required binding needs an explicit source. An explicit
`null` or an unknown field is an admission error. This lets authors choose the
short or explicit spelling while giving the admitted step the same bindings.
The rule applies specifically to the step's parameter-binding collection.

**Step input bindings (historical agreement, superseded by [required binding collections](#required-binding-collections)).** In both finalists, omitting a step's
`inputs` and supplying `inputs: []` each provide zero input bindings. Either
spelling satisfies input binding requirements when the target requires none.
If the target requires an input, admission rejects both spellings. For example,
`sha.bytes` needs an explicit source even when the enclosing composition has
an input named `bytes`. An explicit `null` is invalid. This rule concerns step
inputs only. Composition signatures and export bindings have separate roles.

**Composition export bindings (historical agreement, superseded by [required binding collections](#required-binding-collections)).** Both finalists interpret an
omitted `outputs` collection and an explicit empty list as zero export bindings.
An explicit `null` is invalid. The author supplies the origin of every output
advertised by the composition contract. For `hash160`, both empty spellings
leave `digest` unbound and admission fails before execution. The same binding
rule applies to step inputs, step parameters and composition exports. Admission
checks what the author delivered without guessing whether omission was intended.

**Composition export order (joint decision).** In both finalists, reordering
complete `outputs` entries preserves the composition. Each entry names its
destination port and its source. Writing the entries in contract order can
ease side-by-side review and is optional. In the `pair` fixture, moving
`second ← right.result` above `first ← left.result` preserves both bindings.
The [authoring probe](probe-authoring.php) checks equality of the resolved views
after this reversal. The decision concerns authored exports. Step sequence
retains its execution meaning. Internal storage and presentation order remain open.

**Misspelled field names.** If an author supplies `prot` in place of `port`,
rejecting the unknown field suffices. The associative adapter checks field
names and PHP rejects unknown named arguments in direct constructor calls.
The author corrects the declaration. This case requires no spelling suggestion
or additional diagnostic machinery and gives neither finalist an advantage.
Missing or duplicate occurrence bindings retain the location requirements below.

**Nested binding targets (joint decision, 2026-11-26).** Each binding identifies
its target by the full path of local step identifiers from the selected root.
In the `pair` fixture, `left → end` and `right → end` refer to distinct
occurrences even though both parents reference `finish`. An engineer reviewing
either entry can read the entire target beside its binding. The pair preferred
this compact form for both authoring finalists. The contextual tree produced
the same resolved bindings in the probe. Inserting `wrap` above the two siblings
requires updating each affected path, whereas the tree can wrap their group
once. Admission rejects stale paths. The decision concerns nested binding
targets. Ordinary data connections retain their existing port scopes.

**PHP authoring of occurrence paths (joint decision).** In both finalists the
author supplies an ordered PHP list of local step identifiers. With `pair`
already selected, `['right', 'end']` addresses the terminal under `right`.
Lucas found the sequence easier to read directly as separate identifiers.
A delimited string such as `'right/end'` would require separator rules.
The existing wrapper control prepends `'wrap'` and rejects the stale path.
Each intent choice has exactly two required fields (joint C2 decision, review
item 4). `at` gives the ordered, nonempty list of local step identifiers from
the selected root. `composition` names the composition chosen for that
occurrence. Both reviewers found the complete entry readable. The same
composition may be selected at distinct paths. A repeated path within the
same binding set fails even when both choices name the same composition.
Diagnostic formatting and internal path storage remain open.

**Missing required occurrence binding (joint decision, 2026-11-27).**
Admission reports the reason, the selected root and complete occurrence path,
and identifies the binding declaration the author must edit. In the sibling
fixture this locates the missing binding at `pair / right → end`. When several
intent declarations use `pair`, the diagnostic must distinguish the affected
binding set. These logical identifiers suffice. A source line number is optional.
The diagnostic representation agreed below covers this case.

**Duplicate occurrence binding (joint decision, 2026-11-27).** When admission
detects a second binding for an occurrence, the diagnostic identifies the reason,
the responsible binding declaration, the selected root and the full duplicate
path. In the sibling fixture, the collision is at `pair / left → end`.
The probe already looks up the path in its binding map and rejects a duplicate,
including an identical assignment.
Declaration identity must be available from the admitting context when multiple
binding sets share a root. Positions of the two entries are optional. Reporting
both would require retaining or recovering the earlier position. The agreement
requires no secondary execution trace.

**Occurrence binding diagnostics (joint C2 decision).** Missing and duplicate
bindings share an exception class. A read-only property distinguishes the two
specific reasons independently of the message. The readable message identifies
the responsible binding declaration, selected root and full occurrence path.
A caller can check the reason even as the wording changes. Both cases abort
admission and require the same location data. The concrete property name,
value type, message wording and wider public exception hierarchy remain open.

The [authoring probe](probe-authoring.php) exercises both failures for two
fixture binding sets sharing the same root and occurrence paths. The fixture
caller supplies the set identity. Detection already has the encoded path used
for lookup and the root (the first composition on the stack during expansion).
Only the failure branch formats the message. These controls exercise trusted
fixture identifiers; production diagnostic containment remains to be qualified.

**Source retention and independent inspection (exploratory).** The
[source retention probe](probe-source-retention.php) redirects only the right
occurrence in `pair` from `finish` to an identical declaration named
`finish-copy`. Both declarations produce the same expanded nodes and exports.
Replaying either supplied declaration checks its resolved behavior. The view
alone cannot identify which declaration was supplied.

With the nine associative declarations already in memory and destination slots
preallocated, one detached copy added 49,680 live PHP heap bytes, eight copies
added 397,440, and one copy shared across eight slots added 49,680 on both
PHP 8.3.36 and 8.4.27. This measures extra array storage with immutable strings
available for reuse. It excludes source retrieval, execution, peak memory and
audit tooling.

**Admitted plan (joint decision).** Keep the owned, validated and resolved data
needed by the plan. Do not retain a separate full copy of the author’s declaration
in each plan. An independent auditor can repeat structural resolution given the
corresponding declaration and assembly inputs. Temporary copies used to detach
caller references during admission serve a different purpose. The
[C5 recovery question](#c5-open-question--recovery-of-the-admitted-declaration)
tracks how to obtain the matching source after admission. C6 owns inspection of the step-to-implementation mapping.

**Temporary copy versus integrated admission (exploratory).** Run
`php docs/pips/PIP-0003/M05/probe-integrated-admission.php` to compare the
existing snapshot with a variant that checks every normalized declaration's
leaves while indexing it. The index temporarily shares source arrays. The
common resolver builds the returned nodes and exports from resolved values.
Both PHP 8.3.36 and 8.4.27 passed 122 prerequisite and 25 comparison controls.
Both finalists produced equal views across eight cases each. Mutating caller
aliases to a step identifier, capability target and input reference after
admission preserved the integrated view. Both strategies rejected a mutable
leaf in the selected flow and in an unused sibling. Removing the leaf check
allowed the unused sibling's invalid value through.

For the same nine normalized declarations already in memory, selecting
`hash160` used 60,216 extra peak PHP heap bytes in the snapshot path and
12,528 in the original integrated probe on each runtime. After both variants
reused the same per-declaration index insertion, the peaks were 60,216 and
12,560 bytes respectively. This includes indexing and
resolution, excludes authoring adapters and measures neither time nor process
memory. The variant still visits all normalized leaves.

Failure precedence differed: an early duplicate flow identifier and a later
invalid leaf yielded `non-data-leaf` in the snapshot and `duplicate-flow` in
the integrated variant. Both rejected before returning a plan.
This comparison exercises normalized fixtures with scalar leaves and a common
resolver. Production admission, arbitrary PHP graphs and final storage remain
open. [Reproducible comparison](probe-integrated-admission.php).

**First detected structural failure (joint decision).** Admission follows a
predictable sequence of checks. The same inputs and check sequence produce
the same first failure. Detection aborts the invocation immediately. For the
two independent faults above, either check sequence is admissible, with no
required priority between the faults. Contractually ordered checks retain
their prescribed sequence.

**Integrated construction (joint decision).** Validate the normalized source
values while indexing the declarations. Use that index to resolve connections
and construct the plan from owned data. After admission, changes to the
author’s data cannot alter the plan. This strategy dispenses with a temporary
copy of the complete source. Admission may copy individual values or
structures when needed to detach them. The later [ownership decision](#assembled-plan-ownership-decision)
records what must be bound together and leaves the outer PHP type open.

**Binding entry spelling (joint decision).** Step inputs, step parameters and
composition exports use a list of single-entry maps. In each entry the key
names the destination port and the value identifies the source. For example,
the input binding in `ripe` reads:

```php
'inputs' => [
    ['bytes' => ['step' => 'sha', 'output' => 'digest']],
],
```

Here `bytes` names the destination on `ripe`; the inner `output` identifies the
output on `sha`. Keeping one entry per binding preserves repeated destinations
for rejection. Contract port names follow the project identifier convention. The required initial letter keeps a destination textual when PHP receives it as an array key.

The [binding entry probe](probe-binding-entry.php) normalized all 37 fixture
bindings identically on PHP 8.3.36 and 8.4.27. Both outer lists retained
repeated destinations with identical or different sources for rejection by
the existing binding check. A flat map retained only the last value. For the
text port `'0'`, the explicit field preserves the string at the adapter,
whereas PHP converts the singleton map key to an integer before admission.
The latter control illustrates why the first-character rule matters.

**Simple source references (joint decision).** A composition input reference
has the form `['input' => 'bytes']`; a composition parameter reference has the
form `['parameter' => 'network']`. Each reference carries exactly one scope
key and the name of a port in that scope. For example, in the step binding
`['bytes' => ['input' => 'payload']]`, the receiving port is `bytes` and its
source is the enclosing composition's input `payload`. The
[binding probe](probe-binding-entry.php) checks that both forms normalize
like their earlier records, resolve distinct values when both scopes contain
`network`, and reject a reference containing both keys.

**Earlier step outputs (joint decision).** An output reference explicitly names
the earlier local step and its output port, as in `['step' => 'sha', 'output' => 'digest']`.
Both fields are required even for a single-output step. Naming their roles
lets the author read the reference without remembering a positional convention.
Admission checks both names and resolves the port on that step.

**Field projection (joint decision).** Every authored field projection uses
two named fields. `from` contains the complete reference to a composition
input, parameter or earlier step output. `field` names the member selected
from that value. For example:

```php
['from' => ['step' => 'derive', 'output' => 'node'], 'field' => 'publicKey']
```

The same grouping applies to `['from' => ['parameter' => 'network'], 'field' => 'segwitHrp']`.
A whole-value connection uses its origin reference directly. In human review,
the explicit grouping made the boundary between a compound origin and its
selected field readable without mentally grouping the step and output names.

The [projection probe](probe-projection.php) reuses the same existing source
validators for both candidates. The flat adapter removes `field` from a local
array before validating the remaining origin. The grouped adapter validates
the two outer fields and passes `from` directly to the same origin routine.
Both produced identical internal references and resolved symbolic values for
four fixture projections and one input control. Both rejected mixed scopes,
incomplete output references, missing fields and unadvertised field names
(the latter via the existing fixture allowlist, without C3 type qualification).
For adaptation alone, median microseconds per four projections (flat / grouped)
were 3.482 / 3.508 on PHP 8.3.36 and 3.688 / 3.826 on PHP 8.4.27 with CLI
OPcache disabled. These observations do not measure full admission or execution.

**Laboratory optimization for validated bindings.** After `links()` verifies
port membership, uniqueness, reference shape and complete coverage, its map
already has the only possible order for zero or one port. The lab returns
that map directly. For multiple ports, `array_replace($required, $found)`
retains contract key order and replaces every signature value with its
validated source. Complete coverage is essential to that last property.

The [ordering comparison](probe-binding-order.php) covers 49 collections
(16 empty, 29 singleton, four with two bindings) and checks reversed textual
and numeric keys. With CLI OPcache disabled, median microseconds per fixture
set for final ordering alone were 6.682 / 6.347 / 4.335 on PHP 8.3.36 and
6.487 / 6.355 / 4.232 on PHP 8.4.27 (PHP loop / always replace / adopted).
A separate alternating comparison of the complete `links()` call against
revision `99d6cda` gave 22.545 / 21.859 and 22.742 / 22.677 respectively
(original / adopted). End-to-end admission and production throughput remain
unmeasured. This internal change applies to either authoring spelling.

**Step list (joint decision).** Every composition in the initial scope explicitly
declares an ordered, nonempty `steps` list. The associative adapter rejects
omission and an empty list at admission. Reopen this rule if a concrete contract
requires assembly to select between valid connections and direct wiring in
the caller would lose that independent choice.

**Zero-step compositions (fitness only).** The
[zero-step probe](probe-empty-composition.php) varies only the test catalogue's
empty-list gate. The existing catalogue requires at least one step. A synthetic
contract may return either of two already-admitted addresses in the same
context. Two separately selectable declarations export opposite input origins
with zero nodes. Binding either declaration at the same intent occurrence
changes the origin without changing the parent. This illustrates independent
selection; a fixed origin can already be connected directly. The probe works
on normalized symbolic data and exercises no request or provider. Omitting
`steps` still fails source admission.

Missing exports, unknown sources, missing intent choices and cycles still fail.
A blanket relaxation allows a false HASH160 declaration to export its input as
the digest. A selective fixture gate rejects that empty declaration; adding
real but unused hash steps already defeats a step-count check as a semantic
test. The test-only switch illustrates the distinction and is not a proposed
catalogue field. PHP 8.3.36 and 8.4.27 each passed 15 controls, including rejection of empty steps at source admission.
No current delivery contract has demonstrated a need for an independently
selectable wiring-only declaration.

If a future requirement reopens this case, define which export origins are allowed (a direct
input, a parameter or a field projection have different meanings). The C3
dependency is proof that the selected origin fulfils the promised role and
lineage, including any mandatory transformation. C6 would need to serve a
complete result from an export with zero capability nodes and preserve the
auditor's ability to identify the selected declaration from assembly inputs.
These are consequences to assess, not approvals of either mechanism.

**Occurrence choices (historical agreement, superseded by [required binding collections](#required-binding-collections)).** At the authoring boundary, omitting the
collection of intent choices supplies the same empty list as an explicit `[]`.
An explicit `null` is invalid. Every reached intent occurrence still requires
its own explicit choice. The [associative probe](probe-named-references.php)
uses `targets` as the fixture field name. Omitted and empty choices yield the
same HASH160 plan and both fail at the required `encode` occurrence of
`public-address`. The probe checks the rejection reason. A populated list
preserves the two independent choices under `pair`.

**Partial independent review and integrated evidence.** The
[review of bdb44db](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7296231658)
found that the integrated entry lost the binding-set identity and that separate
spelling checks did not exercise a complete authored declaration. Run
`php docs/pips/PIP-0003/M05/probe-integrated-admission.php` from the repository
root. The [literal selected fixture](authoring-lab/selected.php) now passes
through the shared field validators, per-flow indexing and resolution in the
[integrated entry](probe-integrated-admission.php). Eight symbolic plans match
the historical views. Direct assertions cover the two HASH160 connections,
the public-key projection and independent sibling selections. The four location
controls exercise this same entry with two binding sets. Only admission needs
the set identity.

The fixture validates the exact choice fields `at` and `composition`. Omitting either
required field or adding `compositon` alongside a valid selection fails admission.

**Project identifier profile (joint decision, review item 4).** The
[project convention](../../../../README.md#project-identifier-convention) supersedes
both the lowercase-first candidate and the earlier ASCII port initial.
Admission applies the profile to names and their references before resolving
them. The [route controls](probe-local-step-text.php) admit precomposed
`revisão` and `krokŠ` and reject decomposed accents, invisible controls,
pictograms and malformed UTF-8. Escaped offending characters help locate
invisible input. The earlier [comparison](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/commit/ae9eb6e)
records how unrestricted UTF-8 admitted two visually equivalent siblings.

Including the historical associative adapter in the HASH160 heap comparison
gave 105,216 extra peak PHP heap bytes for snapshot construction and 57,560
for integrated construction on both reviewed runtimes. The comparison uses
the historical adapter on both paths. The selected spelling has structural
coverage here and no production performance qualification. C3 retains the
wrong-export counterexample above, C5 the matching-source recovery case, and
C6 the advertised-root coverage case below.

The [independent follow-up](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7332968080) confirmed all four corrections at `f89154b`.

#### Choice collection and intent context — boundary experiment

At [the original boundary experiment](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/052282a/docs/pips/PIP-0003/M05/probe-choice-boundary.php), on PHP 8.3.36
and 8.4.27, 17 controls exercised two experimental entries with the same
resolver. A direct list and a checked record carrying root, network, set and
choices matched all eight reference plans. Both rejected the outer typo for
HASH160 and pair. Two valid sets under pair exchanged terminals. Selecting a
whole row keeps its identity and choices together through lookup. Supplying
the second list with the first identity still resolved successfully, as did
putting that list into the first row before admission.

The mainnet and testnet P2PKH fixtures have identical choices and different
network-dependent plans. The [terminal junction probe](probe-terminal-junction.php)
also rejects a terminal incompatible with the advertised policy. This requires
an explicit association at intent selection. The collection alone cannot
identify the intent. The experiment leaves open who authors the association,
its storage and public spelling. The decision below concerns the collection
within that context.

The [choice cost experiment](authoring-lab/choice-cost.php) measures the
existing entries on the same synthetic `pair` plan. Run the script with PHP
CLI and `-d opcache.enable_cli=0`. After one warm-up batch, nine batches rotate
the three callers. Each boundary batch makes 50,000 calls with a cheap result
in place of resolution. Each full batch admits 500 plans through the original
entries. Medians per call in direct-list / existing-row / assembled-row order:

| PHP | Boundary (ns) | Full admission (µs) |
| --- | --- | --- |
| 8.3.36 | 170 / 652 / 762 | 210.7 / 212.7 / 212.3 |
| 8.4.27 | 189 / 682 / 811 | 208.7 / 212.3 / 209.1 |

Passing an existing row avoids building a new outer map at the call site.
Its measured saving over assembling the row was 110–129 ns in isolation.
The full-admission sample ranges overlap on each runtime. This fixture gives
no reliable end-to-end speed ranking or memory measurement. Both row paths
check the delivered fields once and reuse the list entry. These timings informed the subsequent joint decision below.

#### Required binding collections

Joint decision, 2026-12-02. Each authored step supplies `inputs` and
`parameters`, each composition supplies `outputs`, and the caller supplies
the occurrence-choice list. Write `[]` to declare zero connections. At record
admission, reject missing and unknown fields while the delivered keys are
available. Reject explicit null and non-list collections. During resolution,
check the supplied bindings against the reached contract and occurrences.
An explicit empty list can still leave a required port or choice unbound.

The [independent reviewer](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7332968080)
showed that the old fixture ignored `tragets`. HASH160 succeeded and `pair`
reported a missing nested choice. Unknown-field checks catch a typo, even
alongside the correctly spelled field. Requiring presence also catches removal
of the entire collection while reading a declaration, including an unreached
flow. The pair accepted the extra explicit empties to keep these defects
observable where they originate. The earlier omission agreements above and the
original reviewer disposition remain historical evidence.

The [selected fixture](authoring-lab/selected.php) and
[integrated admission probe](probe-integrated-admission.php) exercise the
revised rule. The [boundary experiment](probe-choice-boundary.php) checks both
a required list argument and a checked record with a required list field. Both
preserve the eight reference plans. The concrete public field names remain open.

The [explicit-collection review](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7348006530) verified all four required collections and eight reference plans at `1541484`. The reviewer reproduced rejection of `tragets` in both HASH160 and `pair` on PHP 8.3.36 and 8.4.27. For the location gap at that revision, compare null `hash160.sha.inputs` and null `hash160.outputs` while selecting `pair`. At the reviewed revision both reported only `binding-list-required`. See the [choice declaration](#selectable-occurrence-choice-declarations) for lookup and the [malformed collection decision](#malformed-binding-collection-diagnostics) for the diagnostic.

#### Collection presence in the selected authoring form

Joint decision, 2026-12-09. All six list fields in the selected associative
form require an explicit value. The owner determines what an empty list means.

| Owner | Required list fields | Meaning of `[]` |
| --- | --- | --- |
| Step | `inputs`, `parameters` | Supplies zero bindings. Resolution checks the reached contract. |
| Composition | `outputs` | Exports zero bindings. Resolution checks the reached contract. |
| Selected binding declaration | `targets` in the fixture | Supplies zero choices. Each reached intent still needs its own choice. |
| Composition | `steps` | Rejected. Every composition in the initial scope declares at least one step. |
| Each occurrence choice | `at` | Rejected. The path must identify an occurrence from the selected root. |

In the [selected entry](probe-choice-boundary.php), removing `targets` from
the `pair` record fails with `missing-map-field`. Supplying `targets: []`
reaches resolution and fails with `missing-occurrence-binding`. Keeping both
choices and clearing the first path fails with `empty-occurrence-path`.
PHP 8.3.36 and 8.4.27 reproduced all three outcomes at `42e5e1f`.

The fixture receives the catalogue as a required function argument. Omitting
that argument raises `ArgumentCountError`. Passing an empty catalogue reaches
root lookup and fails with `unknown-root` for `pair`. C5 owns catalogue supply
and versioning. A proposal that introduces a new authored list should specify
its presence and cardinality there.

#### Selectable occurrence-choice declarations

Joint decision, 2026-12-02. The caller selects and passes one record carrying
the identity of the binding declaration and its required occurrence-choice list.
Passing the selected record directly keeps the two together through lookup and
avoids rebuilding it for admission. Admission checks the record fields and
the list shape, then can forward the validated list and context to the existing
resolver. An explicit empty list supplies zero choices. Each populated entry
still requires exactly `at` and `composition`.

The [sibling comparison](probe-choice-boundary.php) shows why selection matters.
Under the same root, pairing the identity of the first set with the valid list
from the second produces the second plan. Selecting the whole record removes
that separate lookup. Choices misassigned when the record was authored can
still pass. The direct-list entry remains comparison evidence. Public field
names, whether every record carries network context, and C5 catalogue ownership
and storage remain open.

**C2 final review, 2026-12-08.** At `6707182`, the checked-row fixture accepted
an empty declaration identity or one containing a space. With an empty identity
and a missing right sibling, the diagnostic contained the root and occurrence
but left the declaration name blank. The [row entry](probe-choice-boundary.php)
now applies the existing project identifier check once to its delivered
`set` before resolution. Controls reject both malformed identities, admit
`revisão` with complete choices and report that exact name for an incomplete
choice list. This is the entry that exercises selection of a whole record.
The separate `admitSelected` fixture passes the name and choices separately
to exercise flow admission and resolution. Neither fixture implements the C5
catalogue or verifies which valid record its supplier intended to select.

#### Choice identity across laboratory entries

Final review, 2026-12-09. At `28943b0`, the checked row rejected a malformed
`set` but the separate-arguments entry admitted the same choices with an empty
or space-containing identity. The row also let a null or scalar choice list
reach a typed helper and raise a native type error. The split fixture used
`target-list-required` for those shapes. The isolated cost fixture still
omitted the name check made by the row under measurement.

The [whole-record entry](probe-choice-boundary.php) checks raw PHP types before
forwarding. The common [integrated admission](probe-integrated-admission.php)
checks the declaration identifier once, before reading the catalogue. The
existing resolution loop still validates the path and selected composition
of each choice. Both entries reject a malformed identity even for zero
choices. Rechecking the same string at each occurrence could neither distinguish
two valid lists assigned to the wrong owner nor cover a malformed name on
an empty list by itself. The lookup association remains a
[C5 question](#c5-open-question--recovery-of-the-admitted-declaration).

Run the [matched benchmark](authoring-lab/choice-cost.php) with
`--identity` and CLI OPcache disabled. Nine rotating batches after warm-up
measured the same traversal with no name check, one check, or one plus a check
per choice. For the short valid identity `second` and two choices, median
times in those three modes were 102 / 406 / 980 ns (PHP 8.3.36) and
91 / 356 / 896 ns (8.4.27). For 64 synthetic choices the extra repeated checks
added 17.3 / 17.9 µs over checking once. Full admission of the ordinary
two-choice row with one check took 220.5 / 217.5 µs. The 64-choice loop
isolates repeated work; it does not measure full admission at that size or
establish production latency.

#### Binding collection location experiment

At [the experiment revision](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/commit/7386040b7d401a9326faef152ae8cbafa88c6f11), the [diagnostic probe](probe-binding-location.php) used the then-selected reader as
baseline and two experimental readers with the same integrated index and
resolver. With `pair` selected, it independently supplies null and a non-list
map to `hash160.sha.inputs`, `hash160.sha.parameters` and `hash160.outputs`.
It also mutates `encode.inputs` in each of `p2pkh-address` and
`native-witness-address`. Both declarations already use that step name.
The baseline returns the same reason and message for all ten faults.
Both candidates keep the reason and identify the owning composition, field
and applicable step. A malformed entry inside a valid list retains its
distinct reason. All eight reference plans match.

Both readers reuse the list check. One carries the validated composition id
to the field reader and builds its message on failure. The other supplies
the flow id when the exception returns to the flow reader, using an intermediate
exception to carry the field and optional step. Neither searches the catalogue
again or stores diagnostic paths in the plan. The logical names distinguish
these fixtures with valid, distinct declaration ids. Missing or conflicting
owner ids and public message spelling remain outside this experiment.

PHP 8.3.36 and 8.4.27 each passed 57 controls. With CLI OPcache disabled,
`--timing` measures successful full admission of `pair` in nine rotating
batches of 500 after warm-up. Baseline / forward / unwind medians were
200.1 / 202.0 / 202.1 µs and 199.9 / 201.7 / 199.2 µs respectively.
Sample ranges overlap on each runtime. These measurements cover the lab
readers and do not isolate argument passing or quantify failure cost.
#### Malformed binding collection diagnostics

Joint decision, 2026-12-02. When a delivered `inputs`, `parameters` or
`outputs` value has the wrong collection shape and the owning identifiers are
valid and unambiguous, preserve the specific rejection reason and name the
owning composition and field in the message. A step collection also names its
local step. These names locate the authored record even when another root was
selected. Message wording and internal strategy remain implementation choices.

The selected lab reader passes the validated names to the existing shape check
and formats the location on failure. The two cases from the independent review
now report the same reason with distinct locations. The integrated entry also
checks step parameters. The location probe exercises the selected reader
alongside the historical comparison, including both declarations with an
`encode` step, for 76 controls on each tested PHP version.

#### Missing binding collection diagnostics

At `9c6d4b8`, removing `inputs` from either `hash160.sha` or `hash160.ripe`
produced the same message, `Missing field: inputs`. The reason was correct,
but the engineer could not tell which step to edit from the diagnostic.

Joint decision, 2026-12-07. Preserve `missing-map-field` and name the missing
field. For absent step `inputs` or `parameters`, identify the validated
composition id and the one-based step position. For absent composition
`outputs`, identify the one-based catalogue entry. The field check runs before
validation of the current record's id. It formats the position already supplied
by the reader only on failure.

The [integrated probe](probe-integrated-admission.php) selects the unrelated
`pair` root and omits each step collection separately from `sha` and `ripe`.
The diagnostics distinguish steps 1 and 2. Missing `outputs` identifies the
catalogue entry. Supplying an invalid id alongside a missing collection still
reports the missing field and its location. A present null collection keeps
its distinct shape diagnostic.

#### Missing step collections under repeated composition names

Final review, 2026-12-09. The [location probe](probe-binding-location.php)
puts two `hash160` declarations consecutively in the catalogue and selects
the unrelated `pair` root. It removes the second step's `inputs` and gives
that step an invalid id, first in entry 1 and then in entry 2. Both failures
correctly abort with `missing-map-field`. Both report the same composition
name and step position. Reading the incomplete record fails before it can be
indexed, so the duplicate-composition diagnostic cannot locate this fault.

**Joint decision, 2026-12-09.** When a step lacks `inputs` or `parameters`,
abort with `missing-map-field` and identify the missing field, the validated
composition name, the one-based step position and the one-based catalogue entry
in the submitted declaration list. Include the entry even when the name appears
unique so far. A later entry can share the same name. The position locates the
record in that submission and does not require a stable global identifier.
At `02d3acb` the candidate caught the failed read and threw a second
exception carrying the current catalogue position. The selected lab reader
now passes that position to the original field check. It adds one scalar
argument along the step-reading path, computes the displayed ordinal only
on failure, and throws once. Both candidates distinguish catalogue entries
1 and 2. A missing composition-level `outputs` already has its own location.

The [factorial controls](probe-binding-location.php) change the faulting
entry, the missing field (`inputs` or `parameters`), and the step id (valid
or numeric) independently. With only the invalid id the result is
`non-text-field`; with only the duplicate declarations the result is
`duplicate-flow` with both entry positions. With a field missing, the
original diagnostic is ambiguous even with a valid step id. In the
[integrated entry](probe-integrated-admission.php), the field check throws
during the record read, before the call that indexes the record. This
explains the observed first failure without requiring another pass.

Run the location probe with `--catalogue-position-cost`. The table shows median
microseconds per full admission or rejection for original / wrapped / direct
readers, nine rotating batches of 300 after warm-up, CLI OPcache disabled.

| Case | PHP 8.3.36 | PHP 8.4.27 |
| --- | --- | --- |
| Valid pair | 222.89 / 223.97 / 224.25 | 227.20 / 227.23 / 227.11 |
| Missing inputs in the first catalogue entry | 10.98 / 11.91 / 10.90 | 12.05 / 13.15 / 11.46 |
| Missing inputs in the last catalogue entry | 166.79 / 166.98 / 175.06 | 173.33 / 171.33 / 173.55 |

Valid and late-failure ranges overlapped. The direct candidate saved one
exception and had a lower early-failure median on both runtimes. Each reader
visits the same catalogue prefix up to the defect. The additional work of
locating the entry is constant per failed check. These measurements apply
to this fixture, with no production latency claim.

#### Repairing the reported entry and measuring catalogue size

The [scaled location experiment](authoring-lab/catalogue-location-cost.php)
adds 512 authored steps to the same nine-declaration catalogue in two shapes:
256 two-step declarations or one 512-step declaration. The selected HASH160
root stays fixed. For the repair controls, insert a twin of the last declaration
at entry 2, then omit `parameters` from the same validly named step in either
twin. This puts the other occurrence as late as entry 266 or the missing
collection as deep as step 512. All three location-aware readers identify
the exact pair of ordinals. The test repairs the actual record using those
coordinates, resubmits it, observes the duplicate-id failure, then renames the
extra twin and reproduces the original plan. Coordinates refer to the list
that was submitted. They are not persistent source identities.

Timing uses the two shapes without duplicates, on valid input and with the
last step missing a collection. A fourth candidate catches once around the
catalogue traversal, using the current index only if reading fails. Compare it
with the earlier per-declaration catch and direct forwarding. All candidates
first reproduce the eight reference plans. Each cell shows median milliseconds
per admission across three fresh PHP CLI processes (eight rotated batches of
five per process after warm-up, OPcache disabled). These are structural stress
fixtures, separate from the six-route budget.

| PHP | Added declarations × steps | Case | Original | Catch per declaration | Catch around catalogue | Direct |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 8.3.36 | 256 × 2 | Valid | 3.850 | 3.782 | 3.818 | 3.868 |
| 8.3.36 | 256 × 2 | Late failure | 3.693 | 3.704 | 3.724 | 3.725 |
| 8.3.36 | 1 × 512 | Valid | 2.187 | 2.120 | 2.162 | 2.189 |
| 8.3.36 | 1 × 512 | Late failure | 2.165 | 2.217 | 2.196 | 2.259 |
| 8.4.27 | 256 × 2 | Valid | 3.942 | 3.890 | 3.830 | 3.862 |
| 8.4.27 | 256 × 2 | Late failure | 3.937 | 3.890 | 3.847 | 3.946 |
| 8.4.27 | 1 × 512 | Valid | 2.237 | 2.245 | 2.182 | 2.166 |
| 8.4.27 | 1 × 512 | Late failure | 2.251 | 2.194 | 2.253 | 2.214 |

Direct forwarding and the catalogue catch both avoid another traversal. Their
latency ranking varies. Both catch candidates create a second exception on
a missing field. The same generic catch also appends the catalogue ordinal
twice when a composition lacks `outputs`, because its original check already
supplies the entry. Direct formatting identifies the step collection with one
exception and preserves the existing composition-level message. The pair prefers
direct formatting in the lab on these grounds. The agreement specifies the
observable diagnostic and leaves the PHP implementation open.

#### C2 probe consistency review

The 2026-12-09 [catalogue sweep](probe-admission-sweep.php) exercised 231
independent mutations through the whole-record entry. That revision removed
required fields, supplied null collections and unknown fields, removed each
step target and replaced every bound input, parameter and export source with
null. It checked the rejection reason and the location where required, including
records outside the chosen root. Existing probes separately exercise cycles,
scoped choices, immutable records, binding order and operation ownership.

The 2026-12-09 review covered the 29 top-level composition probes, the PHP
caller boundary and all five authoring cost drivers, including the six
output-construction modes, identity and assembly-budget controls, on PHP
8.3.36 and 8.4.27. The lab contains earlier authoring grammars and intentional
negative controls. For example, the historical step reader accepts omitted
bindings. The sweep applies the agreed explicit collections to the selected
entry. The separately pinned provider-graph qualification is outside this C2
review.

Two issues escaped the earlier controls. The
[address assembly benchmark](authoring-lab/address-assembly-cost.php) failed
before measurement because its synthetic declaration ids contained a slash.
It now supplies valid fixture ids, checks the declaration once on each indexing
strategy and verifies rejection of an invalid id through both. The checked row
previously sent integer root and network values to a typed helper, raising a
native type error. It now rejects those raw values with the fixture's text
field reason. The [isolated cost comparison](authoring-lab/choice-cost.php)
reuses the same row-field checks. The network string remains a symbolic marker;
binding a real network definition is a [downstream question](#c5-open-question--recovery-of-the-admitted-declaration).

From the M05 directory, reproduce the 37-script final review suite in each
read-only, network-isolated PHP 8.3.36 and 8.4.27 lab container. The first
loop runs 29 composition probes, the PHP boundary probe and seven cost drivers.
The remaining commands exercise additional modes of those same scripts.
Run timing comparisons sequentially. The drivers also assert fixture behavior.

```sh
set -eu
run() { php -d opcache.enable_cli=0 "$@"; }
for probe in probe-*.php php-boundary-probe.php authoring-lab/*-cost.php; do run "$probe"; done
run probe-binding-location.php --catalogue-position-cost
run authoring-lab/address-assembly-cost.php --budget-fitness
run authoring-lab/choice-cost.php --identity
for mode in --exports --wide --projections --root-inputs --nodes; do
    run authoring-lab/output-construction-cost.php "$mode"
done
```

#### Missing step identifier

Joint decision, 2026-12-04. When a step lacks its required `id` and its
composition id is valid and unambiguous, preserve the missing-field reason
and identify the composition, the field and the step position in the supplied
list. The selected reader obtains the index in its existing traversal. The
shape check formats the one-based position on failure. No position enters
the admitted plan.

The integrated probe selects `pair` and removes the id from each of two
`hash160` steps in separate calls. Both calls retain `missing-map-field`
and identify their respective positions. All 17 composition probes pass
on PHP 8.3.36 and 8.4.27.

#### Duplicate local step positions — experiment

The [duplicate-step probe](probe-duplicate-step.php) sends a 256-step synthetic
composition through selected admission. A unique list succeeds. Collisions at
positions 1/2, 1/256 and 255/256 each produce `duplicate-step`. A separate
model counts local bookkeeping operations on those same lists. During expansion
each successfully resolved step adds exactly one key to the local outputs map.
Thus the current one-based position equals both the traversal index plus one
and the map count plus one at the collision. An earlier match has no ordinal
stored in that map. Scanning for it on failure compares 1, 1 and 255 ids in
the three cases. Recording each first position in a separate local map stores
1, 255 and 255 entries respectively, or 256 for the valid list. Such a map
can be discarded when the current expansion returns. The direct caller path
and the bookkeeping model passed 16 controls per runtime on PHP 8.3.36 and
8.4.27. These counts measure work, not elapsed time or allocated bytes.
#### Duplicate local step diagnostic

Joint decision, 2026-12-04. On detecting a repeated step id, retain the
`duplicate-step` reason and report the owning composition, repeated id and
one-based position of the entry that triggered rejection. The original resolver check reads
the current iteration index and formats the message only on collision.

**Deferred performance question.** Recovery of the first position is outside
the current implementation. Revisit if a maintenance case shows that the
reported location and id are insufficient to find the other entry. Compare
a failure-only search with storing positions per resolved step. Measure their
contribution to full admission on representative nested flows, including time
on success and failure and peak memory. The operation counts above are the
baseline for that comparison. The subsequent coverage decision appears below.

**Coverage experiment.** The
[reproduction scripts and measurements](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7446356332)
compare the earlier reached-only check with three reader variants. All
preserved the eight reference plans. A temporary set in the existing read
loop caught the second sibling with the same ID even under an unrelated root.
On PHP 8.3.36 and 8.4.27 it added about 2.5–2.6 µs to median admission of the
ordinary pair fixture. For a collision at step 2 of 256, it rejected in about
15 µs. Checking the normalized list in a separate pass took about 1 ms there.
An ordered map keyed by ID also caught the collision during reading and raised
the full valid admission heap peak by 5,376 bytes in the long fixture. Timing
depends on workload. The experiment moved uniqueness checking to the reader on its isolated
selected entry path.

#### Sibling step ID coverage

Joint decision, 2026-12-05. Every supplied composition must have unique local
step IDs, including a composition outside the selected root. While reading its
ordered steps, use a temporary set of validated IDs scoped to that declaration.
On collision, abort with `duplicate-step`, the owner, the repeated ID and the
current one-based position. Preserve authored IDs. Different compositions may
use the same ID, and distinct steps may call the same resource. Each expansion
of a reused composition still resolves its own bindings and earlier outputs.

The [integrated controls](probe-integrated-admission.php) repeat the same
collision with roots `hash160` and `pair`. The shared lab resolver still checks
duplicates because some historical experiments pass normalized arrays directly.
The timings above describe the isolated candidate, which checked uniqueness once.

#### Missing composition identifier

Joint decision, 2026-12-04. When an authored composition lacks its required
`id`, admission retains `missing-map-field` and reports the field and the
one-based position of the composition in the supplied list. The selected
reader receives the index from the existing traversal and formats the location
on failure. With `pair` selected, the integrated probe independently removes
the ids of `p2pkh-address` and `nested-witness-address`. Both use the
`key-hash-address` contract. Their positions distinguish entries 3 and 4.

#### Generated catalogue collision experiment

The [catalogue probe](probe-catalogue-collision.php) generates 256 unique
declarations and admits the catalogue with HASH160 selected. Two mutations
independently replace the id at entry 2 or 249 with the valid id from entry
256. Both fail with `duplicate-flow`. The experimental current-position
diagnostic gives the same id and entry 256 for both faults. Adding the first
position distinguishes the two records the generator changed. Renaming only
entry 256 also restores admission and the selected plan, but leaves the
catalogue different from the generator's expected output. Which entry to
edit depends on the author's expected declaration.

On PHP 8.3.36 and 8.4.27 a forward search on failure compared 2 or 249 ids,
respectively, and zero on valid input. Saving positions used 255 entries
before rejection or 256 on success. Both strategies identified the same pair.
These are operation counts on synthetic inputs. Human repair time, wall-clock
latency, peak memory and recovery of generator source locations were outside
the original experiment.

#### Duplicate composition identifier

Joint decision, 2026-12-04. A catalogue collision reports `duplicate-flow`,
the repeated id and both one-based composition positions. The selected index
already appends one validated id per accepted declaration in source order.
On a collision it walks those existing keys until the first match, takes the
current position from the number of accepted entries plus one, and throws.
A valid catalogue performs zero diagnostic scans and stores zero ordinals.
An invalid catalogue incurs at most one such scan per admission.

The [cost probe](authoring-lab/catalogue-cost.php) compares full experimental
admissions of 16, 256 and 1,024 generated two-step declarations on PHP 8.3.36
and 8.4.27. Run with CLI OPcache disabled. After warm-up, eight batches rotate
four variants: current position alone, search the source, search the indexed
keys, or save an ordinal inside each normalized record. Each checks the
resulting plan or failure. At 1,024 entries all four had the same median
incremental PHP heap peak on valid input (3,913,160 bytes) and for a duplicate
at 1,023/1,024 (3,903,712 bytes). The elapsed ranges overlap for those cases.
Inline storage eliminates the linear search but adds an assignment to every
accepted record. This fixture does not establish a material overall timing
or heap advantage for that alternative.

With 1,023 records already indexed, the probe separately times the actual
selected collision branch including throwing and catching. At first positions
2 and 1,023 its medians were 0.83 and 28.33 µs on PHP 8.3, and 0.84 and
26.46 µs on PHP 8.4. The corresponding full late-failure key-search trials
took 13.70 and 13.85 ms. These synthetic admission measurements cover PHP
heap and elapsed time for this workload. Revisit if a representative workload
repeatedly rejects large catalogues and profiles attribute material time to
recovering the locations.

#### Inspection views and admission provenance — experiment

At revision `59f2199`, the selected C2 reader returns an array with nodes and
exports. The [plan view probe](probe-plan-view.php) swaps the two distinct
exports of `pair` in a copy, then requests the same swap through a fresh authored
declaration. The edited copy and the independently admitted view compare
strictly equal. The original stays intact. Passing the edited view to the
selected authoring entry fails with `flows-not-list`. Comparing contents can
establish wiring equality but cannot establish how the caller obtained them.

A separate control uses the historical symbolic runner in its own fixture
format. Redirecting just the result origin from the result builder to the
terminal preserves the entire invocation trace and returns a different
symbolic value. Running the original plan again reproduces the original value.
There is no route from the selected C2 view into this runner or into a shipped
executor at the examined revision. Both controls passed on PHP 8.3.36 and 8.4.27.

#### Operation bound to admitted state

Joint decision, 2026-12-06. Assembly binds the operation to its validated,
resolved state. A caller may edit a detached inspection view. Subsequent
invocations use the bindings established at admission, without accepting a
replacement plan or comparing plan arrays per call. To change the wiring,
submit the revised declaration for admission. The internal PHP layout remains
open. C6 owns the integration check and the [assembly sizing follow-up](#assembly-sizing-follow-up--c6).

#### Invocation cost and expanded plan size — experiment

The [bound invocation control](probe-plan-view.php) captures the compiled
scalar fixture by value. Inspection returns a view. Redirecting its export
changes the editable copy. Invoking the bound operation still yields the
original result builder's value without receiving or comparing a plan.
This tests one fixture ownership model. The public C6 assembly remains open.

The eight reference plans contain 2–11 expanded capability nodes. No numeric
maximum for an expanded plan is agreed. In the [cost probe](authoring-lab/plan-comparison-cost.php)
two calls per parent reuse the same child. Twenty authored steps across ten
acyclic declarations expand to 1,024 capability occurrences. This is a
structural stress fixture with an unused branch, not a qualified HASH160 flow.
Cycle rejection alone does not bound the size across different catalogues.

| Expanded nodes | Independently admitted equal arrays, PHP 8.3.36 | PHP 8.4.27 |
| ---: | ---: | ---: |
| 2 | 0.49 µs | 0.46 µs |
| 32 | 6.80 µs | 6.29 µs |
| 256 | 70.28 µs | 72.02 µs |
| 1,024 | 299.87 µs | 317.01 µs |

Each cell is the median of nine batches of strict comparisons in offline PHP
CLI with OPcache disabled, including loop and callback time. At 1,024 nodes,
ordinary PHP assignment with shared storage measured about 0.05 µs, a first-node
difference about 0.23 µs and a final export difference 304–317 µs. Comparing
contents answers equality, even when two equal values have different histories.
In a separate six-node symbolic runner, full invocation measured 4.82/5.43 µs
and invocation with an independent equality guard 7.07/7.29 µs, respectively.
These measurements cover symbolic invocation and array comparison. The later
[six-route baseline](#address-route-set-assembly-baseline) covers laboratory assembly.
C6 owns [sizing the production workload](#assembly-sizing-follow-up--c6).

#### Public construction of admitted plans

Joint decision, 2026-12-07. Every supported public route that turns author-supplied
data into a usable plan must admit the declaration. This includes any route for
reconstruction from stored data. An auditor can resubmit the corresponding
declaration with the same root, choices, network and catalogue. Changes to wiring
require a fresh admission. C2 does not require a persistence format for the plan.

The [historical object probe](probe-authoring.php) uses a private constructor and
rejects reconstruction from serialized data. The [selected associative entry](probe-integrated-admission.php)
returns a resolved array for inspection. In the [plan view probe](probe-plan-view.php),
resubmitting the same HASH160 declaration reproduces its resolved bindings. Removing
the required `inputs` from `sha` fails admission. Submitting the edited `pair` view
as a declaration fails even though its contents equal the view of a separately
admitted declaration. These controls passed on PHP 8.3.36 and 8.4.27. When a
concrete layout exposes its public construction routes, verify this guarantee
through each route before qualifying it.

#### Resolved output reference — experiment

The [output reference probe](probe-resolved-output.php) follows the selected
HASH160 declaration into the resolved input of `ripe.bytes`. Its destination
is already the key `bytes`. Its source is `['output', ['sha'], 'digest']`.
Expansion uses the full producer occurrence path, including enclosing steps.
The experiment feeds the selected plan to a symbolic reader which looks up a
producer token. The readonly candidate wraps only the resolved output source.
The adapter exists for comparison. No production consumer or layout is qualified.

| Injected error | Observed outcome on PHP 8.3.36 and 8.4.27 |
| --- | --- |
| Exchange the authored names `sha` and `digest` in this fixture | Selected admission rejects the nonexistent earlier output before either reader runs. |
| Exchange the resolved path (array) and port (string) | A literal tuple can carry the error until the typed lookup call. Both the record constructor and a typed function returning the original tuple reject the swap at construction. |
| Supply a field projection to the output reader | The object parameter rejects the raw projection at the call. The array reader rejects its tag. The record adapter also checks the tag. Ignoring the tag when constructing the record accepts the projection payload as an array and a string, then fails later at path lookup. |
| Pick the other valid sibling export from `pair` | Both readers return the sibling's producer token. An output of the right type can still be the wrong occurrence. |
| Overwrite the path of the first export inside the consumer | The local array copy then reads the sibling's value. The admitted array still reads the original. The readonly record rejects the property write immediately and still reads the original. |

Fifteen controls passed on each runtime. The record demonstrates a local write
that PHP can catch and a consumer signature specific to one kind of source.
Constructing a record costs an object allocation in this model. A typed tuple
factory also incurs a call when used. Setup time, heap and invocation time were
not measured. The experiment does not establish a need for an object per
destination binding or per node.

#### Resolved output reference — decision

Joint C2 decision. Represent the origin of a resolved capability output with
an internal readonly record holding the full producer occurrence path and its
output port. Once constructed from admitted, detached data, an attempt by a
consumer to rewrite either field must fail at the write. In the sibling fixture,
this catches a local edit before the consumer can read the other producer's
value. Selecting the wrong valid sibling at the outset is still a wiring error.
The destination port already identifies its binding in the plan.

The adapter and class name illustrate the output-origin decision. Later C2
decisions cover projections, root references and expanded nodes in the
[ownership review case](#remaining-joint-work). Production assembly cost remains open.

#### Output construction during resolution — experiment

The [integrated experiment](probe-output-construction.php) runs three optional
record layouts through selected associative admission. One constructs a record
when expansion registers a capability port. Two construct it on first lookup
during assembly and write it back into the existing table of earlier outputs.
One initially shares the signature's port map and reconstructs the occurrence
path on first use. The other stores the producer node index per declared port
and reads the path already retained by that node. Both check that the step and
port exist before materializing the reference. No invocation cache is involved.

On PHP 8.3.36 and 8.4.27, all eight inspection views matched the historical
tuple plans. Strict object identity held between `depth.node` and `derive.parent`,
including separate instances across fresh admissions. A nested export forwarded
one instance to both its parent's input and its export. Sibling occurrences
and two ports of the same producer remained distinct. Unknown and forward
references still failed.

| Workload | Constructed at producer | Constructed on first use (either variant) |
| --- | ---: | ---: |
| Eight reference admissions combined | 56 | 56 |
| 64 two-output nodes in a chain, one port per node used | 128 | 64 |
| Same 64 nodes, only the final digest used | 128 | 1 |
| Parent ignores a child's export | 4 | 4 |

Constructor counts were checked separately in a temporary copy using a
constructor counter. The last plan retained only three distinct origins:
first use includes resolving the child's declared export even when the parent
does not consume it. A malformed child export still fails admission. The
64-node workloads are structural fixtures outside protocol qualification.

The [cost probe](authoring-lab/output-construction-cost.php) times resolution
on pre-indexed flows and full selected admission. Run it with CLI OPcache
disabled. The table gives median microseconds per full admission (PHP 8.3.36 /
8.4.27) over twelve rotating batches of 100, and incremental PHP heap peak in
bytes in a separate call (equal readings on both runtimes). The constructor
counter and inspection comparisons were outside the timed calls.

| Workload | At producer (µs, bytes) | First use, rebuild path (µs, bytes) | First use, index into nodes (µs, bytes) |
| --- | --- | --- | --- |
| Mainnet P2PKH reference | 260.43 / 263.96, 70,680 | 259.91 / 262.77, 71,304 | 263.38 / 263.25, 70,600 |
| Two-output chain | 789.24 / 787.73, 189,760 | 771.13 / 785.89, 197,656 | 788.15 / 791.76, 184,640 |
| Sparse | 714.31 / 764.27, 189,760 | 690.93 / 731.78, 155,992 | 708.36 / 735.79, 179,680 |

Full-admission timing ranges overlapped. Sparse resolution alone fell from
456.51 / 462.38 µs at the producer to 427.76 / 431.61 µs with path rebuilding.
In the chain, indexing reused stored paths and reduced peak heap, while path
rebuilding raised it despite halving record constructions. In the sparse
fixture, sharing the signature map until use gave the lowest peak. These are
setup measurements of the lab resolver. They do not measure payment processing
or establish a production threshold.

The initial C2 proposal was construction at the producer for the current reference
flows. All their declared capability outputs are used. Reconsider first-use
construction if a representative workload shows enough unreferenced ports to
change assembly cost. The [C6 sizing handoff](#assembly-sizing-follow-up--c6)
owns production measurements.

#### Validating an unused child export before constructing its record

In the [integrated probe](probe-output-construction.php), `unused.ripe.digest`
is a declared export of a reached child composition. The parent ignores it.
The fourth variant validates the producer and port in the child's own frame and
forwards the node index and port through nested bindings. Only a capability
input, capability parameter or root export needs the readonly object. A table
local to admission shares each constructed origin by node index and port.
All child nodes remain in the plan. The eight reference inspection views and
the nested identity controls still pass.

Changing the ignored child's export port to `typo` rejects admission with
`unknown-or-future-output`. With an additional unknown capability later in
the parent, the same child error occurs first. Repairing only the child exposes
the parent error. An invalid field projection at the ignored export is also
rejected. In a temporary negative control, bypassing just the ignored child's
export resolution admitted the port typo with all four capability nodes still
present. These checks exercise the existing structural resolver.

The [cost probe](authoring-lab/output-construction-cost.php) accepts `--exports`.
It compares producer construction, indexed first lookup and construction at
retained use with the same rotating batches and separate PHP heap measurement
as above. The table shows producer / retained-use results for **full admission**.
Constructor counts came from a separate instrumented run, outside the timings.
An unused capability output port and a valid child export ignored by its parent
are distinct workloads.

| Workload | Records | Extra peak bytes (both PHP versions) | Median µs, PHP 8.3.36 | Median µs, PHP 8.4.27 |
| --- | --- | --- | --- | --- |
| Mainnet P2PKH reference | 8 / 8 | 70,680 / 71,664 | 266.75 / 282.63 | 269.95 / 279.02 |
| One ignored child export | 4 / 3 | 26,592 / 26,568 | 84.11 / 89.18 | 84.50 / 87.10 |
| Same child export consumed | 4 / 4 | 26,592 / 26,616 | 84.14 / 84.00 | 85.80 / 88.40 |
| 64 ignored child exports | 130 / 66 | 274,600 / 291,880 | 1,583.25 / 1,633.01 | 1,572.42 / 1,634.04 |

With 64 ignored exports, switching from a table per producer in the initial
prototype to a single table keyed by node index and port reduced the variant's
peak from 312,864 to 291,880 bytes. The indexed first-lookup comparison still
built all 130 records and peaked at 274,520 bytes. Full-admission timing ranges
overlapped for the ignored-child cases. Fewer constructor calls saved 24 bytes
at peak in the original four-node case and increased peak heap by 17,280 bytes
in the larger fixture relative to producer construction. The wide-producer control below tests a different
source of unused records before the joint decision.

#### One capability with many output ports

The earlier sparse fixture distributed 128 ports across 64 producer occurrences.
The [wide-producer control](probe-output-construction.php) offers 128 distinct
named ports on **one** occurrence. Its prebuilt signature is shared across
admissions. The ordinary sparse case exports one port once. Two further cases
hold 128 destination bindings fixed and change only their sources. All layouts
produced the expected occurrence and port for every destination. Repeated uses
shared the same object. A separate constructor count confirmed the figures below.

Run the [cost probe](authoring-lab/output-construction-cost.php) with `--wide`
and CLI OPcache disabled. Each cell gives median full-admission time in µs on
PHP 8.3.36 / 8.4.27 and incremental PHP heap peak in bytes (same on both).
The protocol above measures a warmed resolver with twelve batches of 100.

| Distinct ports used, export bindings | Records, producer / first use | At producer | First use, rebuild path | First use, index into nodes |
| --- | --- | --- | --- | --- |
| 1 of 128, one binding | 128 / 1 | 52.80 / 65.24 µs, 29,592 B | 30.74 / 35.86 µs, 19,648 B | 33.46 / 39.71 µs, 27,680 B |
| 1 of 128, 128 bindings | 128 / 1 | 398.54 / 424.21 µs, 125,480 B | 376.57 / 400.43 µs, 115,536 B | 383.03 / 407.78 µs, 123,568 B |
| 128 of 128, 128 bindings | 128 / 128 | 403.01 / 384.78 µs, 125,480 B | 416.32 / 399.94 µs, 150,568 B | 413.03 / 395.98 µs, 131,168 B |

With a single binding, sharing the port map until first use saved 9,944 peak
bytes and reduced resolution alone from 42.16 / 42.65 to 16.88 / 16.90 µs.
The full-admission batch ranges for those two strategies were disjoint on
both runtimes in that case. With 128 bindings to one port the same byte
saving remained, but full-admission timing ranges overlapped. When all ports
were used, first use with path rebuilding added 25,088 peak bytes. Even the
indexed variant added 5,688 bytes. These are admission costs for synthetic
signatures. Production port utilization and budgets remain C6 questions.

#### Construction at the producer for the current flows

Joint C2 decision. During assembly of the current flows, create one readonly
output origin per declared port at its producer occurrence. Reuse it at each
binding that consumes or forwards the same output. Resolve every declared
export of a reached composition, including one ignored by its parent. An
unknown export source aborts admission in that composition.

All 56 ports across the eight reference admissions were used. Creating the
record at the producer reuses the occurrence path already available there.
The wide sparse fixture establishes a reason to reconsider first-use
construction if a representative catalogue acquires that shape. The
[C6 sizing follow-up](#assembly-sizing-follow-up--c6) owns that measurement.

#### Resolved field projection experiment

The [projection reader probe](probe-resolved-projection.php) admits the selected
mainnet P2PKH declaration using producer-built output origins. At
`keyhash.sha.bytes` the source is a tuple containing the field tag, the existing
readonly `derive.node` origin and `publicKey`. At `encode.payload.version` the
tuple contains the resolved network parameter and `p2pkhVersion`. The [initial candidate](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/433608ca8d7b0ffecd74066b9f4f66c8d6a5f1d9/docs/pips/PIP-0003/M05/probe-resolved-projection.php)
wrapped each resolved pair at the reader boundary for comparison. The reader
returns distinct symbolic values for the imported and derived keys and for the
two version fields.

| Control | Tuple | Readonly projection |
| --- | --- | --- |
| Ordinary reads | Derived key and P2PKH version | Same values, preserving the producer origin object |
| In the consumer, replace the origin with the existing `admit.node` | Local read returns the imported key | PHP rejects the property write, subsequent read returns the derived key |
| In the consumer, replace the field with `p2shVersion` | Local read returns the P2SH version | PHP rejects the property write, subsequent read returns the P2PKH version |
| Change the declaration to select `admit.node.publicKey` before admission | Structural resolver accepts it, reader returns the imported key | Same result |
| Write an unknown field name in the declaration | Structural resolver rejects it before the reader | Same gate |

The local tuple edits leave the admitted plan intact. Seven controls passed on
PHP 8.3.36 and 8.4.27. The wrong initial origin is an existing C3 lineage case
in the [semantic obligations](#schema-and-execution-obligations). The reader is
symbolic and models an internal error. There is no production invocation in this
experiment.

#### Constructing the resolved field projection

Joint C2 decision. When resolving a field projection, construct a private
readonly record from the resolved origin and selected field. Reuse an existing
producer origin directly. A consumer receiving the projection must encounter
an error at the write if it tries to replace either property.

The [integrated reader controls](probe-resolved-projection.php) now receive
records created by the resolver at its existing field branch. The branch
checks the fixture field name and resolves the origin once. Forwarding a
projected input to two child steps gives both the same projection instance.
A separate binding to the underlying output gives the identical producer
origin held in that projection. All eight reference inspection views still
match the tuple baseline. A local tuple edit changed what the symbolic reader
returned. That observation ends at the read. The experiment performs no hash,
address encoding or payment operation.

The [cost comparison](authoring-lab/output-construction-cost.php) with
`--projections` measures pre-indexed resolution and full selected admission,
with CLI OPcache disabled, in twelve warmed batches of 100 per variant.
For mainnet P2PKH, tuple and record full-admission medians were 277.40 and
276.85 µs on PHP 8.3.36, and 270.95 and 272.11 µs on PHP 8.4.27. The timing
ranges overlapped for each of the three mainnet policies and for the HASH160
control. On both runtimes, incremental peak heap was 272 bytes lower for
P2PKH, 136 lower for each other policy, and equal for HASH160. This comparison
supports direct construction without a second traversal. C6 retains production
assembly sizing.

#### Root input reference experiment

During assembly the resolver seeds one entry per input of the selected root
contract. The [root input probe](probe-root-input.php) compares its current
`['input', 'request']` tuple with an optional readonly record holding the
same port name. Child bindings still forward the already resolved source.
In mainnet P2PKH, the inputs of `admit`, `depth` and `result` all received
the identical record. Reading it against two successive symbolic argument
maps returned each map's own request. The record holds only the port name.

| Injected error | Observed outcome |
| --- | --- |
| Author names an absent root input | Both variants reject it during structural admission. |
| Reader locally changes `request` to `typo` | The edited tuple fails at argument lookup. The original plan still names `request`. PHP rejects the record property write immediately. |
| Pass the resolved network parameter to the input reader | The tuple reader rejects its tag. A record-typed reader rejects the argument at the PHP call boundary. |
| Add a second input of the same fixture type and locally select its name | The tuple reader returns that input's symbolic value. The extra input exists only in the synthetic resolver control. |
| Select that other valid input in the synthetic wiring before resolution | Both variants preserve that choice. |

Twelve controls passed on PHP 8.3.36 and 8.4.27. All eight reference plan
views matched the historical baseline. In the [cost comparison](authoring-lab/output-construction-cost.php)
with `--root-inputs`, both variants use the same producer and projection
records. Only the root input layout changes. Full-admission heap peak fell
from 70,408 to 70,248 bytes for mainnet P2PKH and from 57,840 to 57,680
bytes for standalone HASH160 on both runtimes. The twelve warmed batch
timing ranges overlapped for each full admission. Invocation was symbolic.

**Initial proposal.** Construct one private readonly input reference
per root input in the existing setup loop. An input-specific consumer would
get native type checking at its entry and a failed write at the attempted
edit. The guarded tuple already detects an unknown port at lookup with the
present single-input signature. Choosing the correct initial wiring remains
a separate obligation.

#### Root input assembly cost follow-up

A temporary constructor counter on the eight reference admissions measured one
root input record per plan. All eight reached a consumer. Standalone HASH160
retained the reference at one binding, each of the six address plans at three,
and the sibling fixture at two. Deferring construction until the first use
would therefore save zero root input constructions on these plans. Both the
tuple and record variants already seed the root scope once and look up each
explicit binding there. A representative root with many unused inputs or a
binding assembly budget would justify revisiting the cost.

The inspection also exposed separate repeated work in the [lab resolver](probe-authoring.php).
Its capability catalogue function assembles a fixture array on every call.
The resolver used to call it twice per valid capability step, first for
existence and then for the signature. It now retrieves the signature once
and rejects a missing target at the same gate. Mainnet P2PKH has eight
capability nodes, so this removes eight of its sixteen catalogue builds.
All eight plan views matched across the comparison and the missing capability
still raised `unknown-capability`.

In a lab-only comparison against [the previous resolver](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/a1d9b29932f6cc4186072bd6f32765f4c9cf4908/docs/pips/PIP-0003/M05/probe-authoring.php),
both variants used the readonly input record. Over twenty alternating batches
of 100 full mainnet P2PKH admissions with CLI OPcache disabled, median time
fell from 261.13 to 239.63 µs on PHP 8.3.36 and from 270.07 to 251.52 µs
on PHP 8.4.27. Batch ranges overlapped. Rerunning `--root-inputs` with the
revised resolver still showed overlapping full-admission timing ranges for
the two root input layouts and a 160-byte lower incremental peak for the
record in P2PKH and HASH160. The catalogue change is specific to the probe.

#### Resolved root input reference decision

Joint C2 decision. During assembly, create one private readonly reference per
input of the selected root contract in the loop that prepares its input scope.
The reference holds the port name. Each binding to that input reuses the same
reference, and each invocation supplies its own argument value. An attempted
write to the port must fail at the write. In the P2PKH fixture, one reference
serves `admit`, `depth` and `result`.

Immediate detection of an internal edit and reuse across bindings justify the
choice. The [assembly comparison](#root-input-assembly-cost-follow-up) found
overlapping timing ranges for the two input layouts. The observed peak heap
difference was secondary.

#### Root parameter reference experiment

The [integrated parameter probe](probe-root-parameter.php) compares the
existing tuple with a readonly record holding the port and the fixture network
marker. The candidate builds the record in the existing root parameter loop.
Both variants forward the origin through the selected intent to the terminal.

In the three address policies on both networks, changing the network in a local
tuple copy redirected a symbolic field read while the stored projection kept
the original network. With the candidate, PHP raised an error at the assignment
to either the network context or the port. A two-consumer P2PKH fixture produced
distinct projections referencing the same parameter object. Separate admissions
for mainnet and testnet retained distinct objects and contexts. All 27 controls
passed on PHP 8.3.36 and 8.4.27.

The candidate protects an already bound port and context. The exercise uses
string markers and symbolic reads. Production network qualification, encoder
behavior and assembly performance require separate evidence. The comparison informed
the following decision.

#### Resolved root parameter reference decision

Joint C2 decision. In the loop that prepares the selected root's parameter
scope, construct one private readonly reference per root parameter. It holds
the port and the context bound at assembly. Every connection to that parameter
within the assembly reuses the same reference. An attempted write to either
property must fail at the assignment.

The [parameter experiment](#root-parameter-reference-experiment) demonstrates
why the readonly projection alone is insufficient once a reader takes its
origin into a local variable. C3 will [verify context stability](#network-context-stability-to-verify-in-c3)
through the actual construction and access paths before accepting a concrete
network context type.

#### Expanded capability node experiment

The [node probe](probe-capability-node.php) compares the existing array with
a readonly record constructed where expansion already appends each capability
occurrence. Both retain the path, selected capability and two resolved binding
maps. The eight reference plans produced equivalent node and export values.

In HASH160, changing the local array node's `bytes` binding made a symbolic
reader of the RIPEMD-160 step read the original input bytes instead of the
SHA-256 digest. Both origin records remained intact. In the sibling fixture,
assigning the right node's capability to the local left node selected the
other symbolic operation with the same ports. The stored array plan retained
its original bindings in both cases. The readonly node rejected both writes at
the assignment. A reader can still extract a separate working map, rewrite it
and consume that copy. The guarantee covers the node and reads through it.

All 15 controls passed on PHP 8.3.36 and 8.4.27. The experiment exercises
structural admission and symbolic consumption. The [follow-up](#expanded-node-consumption-and-construction-cost) measures
fixture assembly and traces symbolic exports. Both experiments informed the
[expanded node decision](#resolved-capability-node-decision).

#### Expanded node consumption and construction cost

The [consumption probe](probe-node-consumption.php) admits the selected source,
uses four symbolic operations and reads the declared exports. For both node
layouts it tests the ordinary sibling choices, reversed choice-list order,
exchanged targets, a common target and an absent sibling choice. Resolution
kept the two occurrence paths distinct. Only exchanging the declared targets
exchanged the two distinct results. The absent choice failed at admission.

In the fault control a reader consumed a copy with the right target assigned
to the left node. Both exports then returned the right marker. An invocation
bound to the original plan still returned the two expected markers. In HASH160
a detached map edit alone left two bound invocations intact. Feeding that map
to a permissive internal consumer changed the exported marker from
`ripemd160(sha256(A))` to `ripemd160(A)`. A fixture dispatcher taking the
admitted node as a typed argument rejected a map at the call. A typed argument
checks the kind of value supplied; choosing the correct occurrence and using
its admitted wiring are still the dispatcher's responsibilities. The 14
follow-up controls passed on PHP 8.3.36 and 8.4.27.

The [construction benchmark](authoring-lab/output-construction-cost.php)
compares the array, the record created in the expansion loop and conversion
of completed array nodes in a second pass. Run it with `--nodes` and
`php -d opcache.enable_cli=0`. The table reports median time in microseconds
for full admission, including resolution, as PHP 8.3.36 / 8.4.27. The heap
column is incremental PHP peak usage for array / direct record / second pass
in bytes and agreed across runtimes.

| Case | Array (µs) | Direct (µs) | Second pass (µs) | Peak bytes |
| --- | ---: | ---: | ---: | ---: |
| HASH160, 2 nodes | 194.99 / 190.34 | 195.88 / 188.99 | 198.55 / 189.65 | 57,680 / 57,416 / 57,680 |
| P2PKH, 8 nodes | 257.68 / 253.75 | 258.95 / 254.98 | 260.38 / 258.75 | 70,112 / 68,528 / 70,112 |
| 64 ignored child exports, 130 nodes | 1,266.72 / 1,293.38 | 1,285.82 / 1,311.24 | 1,305.33 / 1,322.04 | 274,440 / 240,384 / 274,440 |
| 512 calls to HASH160, 1,024 nodes | 9,803.74 / 9,868.09 | 9,880.86 / 9,830.57 | 10,079.87 / 10,193.89 | 1,945,264 / 1,675,192 / 1,945,264 |

Each mode ran in rotating order over 12 warmed CLI batches, with 100, 100, 31
and 4 admissions per batch respectively. Full-admission ranges for array and
direct record overlapped in every case. With 1,024 nodes the direct record
saved 270,072 peak bytes. The second pass kept the original peak and visited
every node again. For resolution alone at that size the array/direct medians
were 7.58/7.71 ms on 8.3 and 7.62/7.77 ms on 8.4.

Separately, building and releasing 1,024 nodes with the same four already
resolved fields cost 133.81/221.00 µs for array/direct on 8.3 and
141.74/233.75 µs on 8.4. The isolated ranges were disjoint. Holding all
nodes raised the peak by 405,560/135,224 bytes. This isolates the container
construction trade-off. The full admissions include catalogue reading, binding
validation and expansion. These workloads establish neither a production
latency budget nor a need to pool or lazily reconstruct nodes.

#### Address route set assembly baseline

The [grouped assembly benchmark](authoring-lab/address-assembly-cost.php) retains
all plans for the advertised public-address routes until the last one is built.
The one-policy scenario uses P2PKH on both networks as a first-increment
example (three declarations, two plans, 16 nodes, maximum path depth two).
The completed initial policy set uses five declarations, six plans, 52 nodes
and maximum path depth three. Input data is already in memory. The structural
cost excludes PHP startup, definition and provider provisioning, receiving
assembly, semantic qualification and address invocation.

One strategy calls the existing admission entry for each route. The comparison
reads and indexes the same source once per assembly, then calls the same
resolver separately for each route, with its own choices and network. Across
both layouts and both strategies the route plans matched independent admissions
of the original fixtures. Removing the last route's choice rejected the group.
Sharing a validated index inside one assembly is a C6 candidate. Cross-assembly
caching and production failure ordering were outside the experiment.

Run `php -d opcache.enable_cli=0 authoring-lab/address-assembly-cost.php` from
the M05 directory in the PHP 8.3.36 and 8.4.27 CLI containers. Three fresh
processes per version each measured 200 individual warmed group assemblies
per strategy and layout, rotating their measurement order. The table reports
the range of the six process-level p95s, rounded to microseconds. Peak is
incremental PHP heap above the preloaded fixture baseline. Retained bytes
were sampled after construction while all plans remained live. Both heap
measures agreed across the measured processes. Host CPU: Xeon E5-2680 v4.

| Routes | Source reads per assembly | Node | p95 (µs) | Peak (bytes) | Retained (bytes) |
| ---: | ---: | --- | ---: | ---: | ---: |
| 2 | 2 | Array | 363–461 | 57,688 | 20,424 |
| 2 | 2 | Record | 363–463 | 53,992 | 16,200 |
| 2 | 1 | Array | 259–337 | 57,304 | 20,424 |
| 2 | 1 | Record | 268–338 | 53,608 | 16,200 |
| 6 | 6 | Array | 1,342–1,518 | 111,448 | 65,032 |
| 6 | 6 | Record | 1,355–1,528 | 98,248 | 51,304 |
| 6 | 1 | Array | 645–729 | 111,064 | 65,032 |
| 6 | 1 | Record | 654–736 | 97,864 | 51,304 |

#### Six-route laboratory review threshold

**Joint decision.** Investigate a reproducible six-route assembly p95 above
2 ms or incremental PHP peak above 128 KiB on the reference host. The original
proposal allowed about 31% and 18% above the largest respective observations
in the [first measurement](#address-route-set-assembly-baseline). Both signals
use the same threshold for each node layout and catalogue reading strategy.
The benchmark reports each crossing and completes the run. C6 owns [production sizing](#assembly-sizing-follow-up--c6).

Repeat a crossing in a fresh process with the same workload, runtime, OPcache
setting and strategy. On recurrence, compare the candidate with a matched
baseline and investigate the source of the change. A single aggregate can flag
an excursion; attributing a regression needs a comparison. For implementation
changes that could affect assembly cost, compare with the matched baseline
even when both results are within budget. For example, both source reading strategies
in the original baseline stayed within 2 ms even though reading the catalogue
per route roughly doubled the record p95.

The [benchmark](authoring-lab/address-assembly-cost.php) classifies raw integer
nanoseconds and bytes before rounding for display. Exact equality is within
budget. Controls exercise values below both limits, equality, time alone one
nanosecond over, heap alone one byte over, and both over. Classification takes
only the two measurements; the two-route scenario has no agreed threshold.

A fresh series of three processes per runtime, 200 samples per mode per process,
produced one crossing among the 24 six-route measurements. The per-route array
on PHP 8.3.36 reached 2.165 ms with a 111,448-byte peak. The ordinary phase
of two subsequent PHP 8.3.36 processes measured 1.380 and 1.355 ms for that
mode. The excursion did not reproduce. Its cause remains unknown.

For a counterexample with unequal headroom, run the same benchmark with
`--budget-fitness`. After the ordinary samples, each mode holds an extra
24 KiB string through a separate peak measurement. The control reports the
resulting peak with the original timing sample. Two fresh processes per runtime
gave the following peaks in bytes on PHP 8.3.36 and 8.4.27:

| Source reads | Array, ordinary | Array, extra payload | Record, ordinary | Record, extra payload |
| ---: | ---: | ---: | ---: | ---: |
| 6 | 111,448 | 140,120 | 98,248 | 126,920 |
| 1 | 111,064 | 139,736 | 97,864 | 126,536 |

The measured increase was 28,672 bytes in all four modes. Only the arrays
crossed 131,072 bytes with the extra payload. This injected cost illustrates
how the same signal can identify a genuine difference in headroom. It adds
no work to the ordinary six-route assembly and establishes no requirement to
prefer a layout or to reject an assembly at runtime.

#### Resolved capability node decision

Joint C2 decision. When expansion appends a capability occurrence to the plan,
construct one private readonly node holding its occurrence path, selected
capability, resolved input bindings and resolved parameter bindings. The
resolver already has all four values at that point. Preserve the resolved
references in those bindings. Attempts to replace the target or reassign a
binding on the node must fail at the write.

The [symbolic reader controls](#expanded-node-consumption-and-construction-cost)
showed how changing a local array node could redirect a read or select a sibling
target while the original plan stayed intact. The direct record blocked both
writes and used less peak heap than converting completed array nodes in a
second pass. C6 owns the integration check that dispatch consumes the wiring
of the admitted occurrence. The concrete dispatcher signature, catalogue
index reuse and production assembly budget remain open.

#### Assembled plan construction and consumption — experiment

The [plan ownership probe](probe-assembled-plan.php) exercises the selected
associative entry and the same symbolic reader with two owners. One stores
the admission result in a private readonly property. The other captures it by
value in inspection and invocation closures. A negative control accepts a
resolved array directly in a public readonly constructor and invokes the same
reader. These are laboratory alternatives. The earlier Snapshot fixture also
restricts construction, but uses a different admission entry.

| Control | Direct construction from edited data | Operation bound at selected admission |
| --- | --- | --- |
| Reverse dependent HASH160 nodes | Construction succeeds. Reading RIPEMD-160's input raises a missing SHA output warning, trapped by the probe at invocation. | Reversing the authored steps fails at admission with `unknown-or-future-output`. Reversing the inspection copy leaves the bound digest intact. |
| Exchange the two exports of `pair` | Both producers exist. The reader returns the sibling values under the opposite names. | The original invocation preserves both exports. Submitting the revised **declaration** admits the other wiring as a distinct operation. Submitting the inspection view as source fails. |
| Reverse independent sibling nodes | The reader visits right before left. The reader still returns exactly the original values. | The inspected order of the bound operation still starts with left. |

Readonly blocks replacing either collection on the negative control after
construction. It cannot establish which declaration supplied the initial
order or exports. Both bound owners use the collections already returned
together by resolution. Neither repeats dependency checks or compares plans
at invocation. The object allocates one outer owner per assembly. The closure
fixture creates two closures per assembly. This experiment compares behavior
and makes no latency or memory ranking.

#### Assembled plan ownership decision

Joint decision, 2026-12-08. The operation owns the ordered capability
occurrences and the origin bound to each named export as one admitted state.
Assembly binds both once. Invocation supplies its arguments separately and
uses that state even after a caller edits an inspection view. Changing the
wiring requires admitting the revised declaration through a supported
[construction route](#public-construction-of-admitted-plans).

The [construction controls](#assembled-plan-construction-and-consumption--experiment)
satisfied this guarantee with both a private readonly property and capture by
value. C2 leaves the outer PHP type open. A second dependency scan cannot
recover the declared order of independent siblings or detect exchanged
exports that both have valid producers. C6 owns the [dispatch checks and
the condition for reconsidering a dedicated type](#assembled-plan-dispatch-checks--c6).

#### Duplicate destinations across the supplied catalogue

Experiment preceding the scope decision below. At `a7ef662` the selected reader preserves
each destination and its source as a list entry. During expansion, `links()`
checks the reached contract and indexes those entries by destination. A
duplicate in HASH160 therefore fails when selecting HASH160 and passes when
selecting `pair`. The [reproduction](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7590180630)
also covers step parameters and exports.

The [lab comparison](authoring-lab/binding-destination-cost.php) keeps the
same resolver and selects a reader and binding matcher for the experiment.
The current reader uses `array_map`. A loop-only control uses `foreach` and
keeps the same list. The set candidate additionally checks a temporary set
per list. The map candidate checks the destination before insertion and
keeps the normalized source under that key. The matcher receives that checked
map and verifies port membership, coverage and contract order on each reached
occurrence. Resolution still binds each source in its occurrence's scope.

Both candidates rejected identical and different sources for the same
destination in step inputs, step parameters and composition exports, under
both affected and unrelated roots. All eight ordinary plans matched. Controls
covered reversed two-port order, missing and unknown ports, and a future
output. In the overwrite control, a second `first` export pointed to the
right sibling. The checked map rejected it. Collapsing the entries before
admission gave a valid plan exporting the right result under both names.

Run `php -d opcache.enable_cli=0 authoring-lab/binding-destination-cost.php`
from this milestone directory. Times below are microseconds, the median of
three fresh process medians on each runtime. Each process rotated the four
modes across 180 samples per workload (60 for the 128 extra unselected
declarations). The six-route workload retained six plans with readonly nodes,
admitting five supplied flows separately for each route. Fixture setup was
outside the timer. The first row measures only reading and indexing the
ordinary catalogue.

| Workload | Current | Loop only | Separate set | Reused map |
| --- | ---: | ---: | ---: | ---: |
| Read and index, PHP 8.3 / 8.4 | 144 / 143 | 126 / 124 | 128 / 127 | 125 / 123 |
| Admit pair, PHP 8.3 / 8.4 | 210 / 206 | 191 / 187 | 193 / 191 | 185 / 181 |
| Six routes, PHP 8.3 / 8.4 | 1,157 / 1,152 | 1,071 / 1,070 | 1,085 / 1,086 | 1,024 / 1,023 |
| Pair plus 128 unselected flows, PHP 8.3 / 8.4 | 1,948 / 1,947 | 1,700 / 1,690 | 1,732 / 1,761 | 1,679 / 1,668 |

Across PHP 8.3.36 and 8.4.27 the six-route map p95 ranged from 1.10 to
1.22 ms. Extra peak PHP heap fell from 97,328 B with the separate set to
91,016 B with the map. The loop-only control accounts for part of the
improvement over the current reader. The comparison concerns symbolic
admission with an experimental matcher hook. Production dispatch, catalogue
reuse across routes and workloads with very wide port signatures were outside
the measurement.

The initial proposal extended duplicate destination rejection to every
supplied declaration. The map measurements established feasibility, and the
unrelated-root control exposed the change in admission behavior.

**Joint decision, 2026-12-12.** Admission rejects a repeated destination in a
reached step input, step parameter or composition export list, including an
identical assignment. The author corrects the conflicting entries. Preserve
the conflict through reading so that resolution can reject it before either
assignment is used. A duplicate destination confined to an unreached list
allows the selected root to proceed if its other admission checks pass.
With a duplicate `hash160.sha.inputs.bytes`, the same supplied catalogue
admits the reference `pair` plan and rejects `hash160` with `duplicate-binding`.

This decision concerns destination uniqueness within one list. Required field
and collection shapes and [sibling step IDs](#sibling-step-id-coverage) still
undergo catalogue-wide validation. The selected reader and resolver already
implement the agreed scope. The early-reject set and map remain comparison
evidence. Any future optimization must preserve both the unrelated-root
success and the reached-root rejection, including when the two sources differ.

#### Remaining joint work

**Executor handoff for independent C2 review.** The following checks cover
the selected associative form. Earlier candidate comparisons retain their
historical status.

| Review question | Agreement and case to replay |
| --- | --- |
| What does the author supply? | Inspect the [selected declaration](authoring-lab/selected.php) and [collection inventory](#collection-presence-in-the-selected-authoring-form). Follow `ripe.bytes` back to `sha.digest`. Compare an absent collection with an explicit empty list under a reached contract. |
| Which errors can admission detect? | Start at the [in-memory input](#fixed-field-occurrences-at-admission). Contrast an author-side overwrite with two delivered bindings for one destination. Apply the [reached-list decision](#duplicate-destinations-across-the-supplied-catalogue) to the same catalogue under `pair` and `hash160`. Compare the [catalogue-wide rule for sibling step IDs](#sibling-step-id-coverage). |
| Can the engineer locate a binding or a malformed step? | Replay the two `pair` siblings in the [selected declaration of choices](#selectable-occurrence-choice-declarations) and a [missing step collection under repeated composition names](#missing-step-collections-under-repeated-composition-names). Check the reason and the location needed to edit the supplied declaration. |
| What state can a caller change? | Follow the [private capability node](#resolved-capability-node-decision) and [assembled plan](#assembled-plan-ownership-decision). Edit an inspection view, invoke the bound symbolic operation and compare both named exports. Changing the wiring requires new admission. |

For the ownership case, trace the [root input](#resolved-root-input-reference-decision)
or [root parameter](#resolved-root-parameter-reference-decision) through a binding.
For an earlier step's output, follow [construction at the producer](#construction-at-the-producer-for-the-current-flows)
and the [resolved field projection](#constructing-the-resolved-field-projection).
The [six-route threshold](#six-route-laboratory-review-threshold) explains when
a measured assembly cost warrants investigation.

At `e77c0f9` the executor reran the 29 top-level composition probes,
`php-boundary-probe.php` and the destination comparison on PHP 8.3.36 and
8.4.27. All passed. The [last independent partial review](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7348006530)
covered explicit collections at `1541484`. Final independent review of C2
was requested for [the submitted revision `390ab0f`](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7657484979).

#### Independent review and follow-up

The [independent verdict](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7676494701) approved
`ea73d28` with zero blockers and five non-blocking findings. It covered the
merged tree, all 31 submitted laboratory scripts on PHP 8.3.36 and 8.4.27,
and six adversarial checks. The following dispositions describe subsequent
executor work. Public signatures and failure taxonomy remain open.

| Finding | Disposition and case to replay |
| --- | --- |
| F1 — projection fields | The selected projection reader uses the same exact-field check as an earlier output reference. A missing `field` now names the missing key. Extra `typo` and misspelled `frmo` name the unknown key. The [catalogue sweep](probe-admission-sweep.php) checks the original cases while selecting the unrelated `pair` root. |
| F2 — repeated composition names | The same sweep moves a null input, parameter or export list, or a duplicate sibling step ID, between two `hash160` declarations. The lab reports the one-based catalogue entry for each failure using the current reader index. The reason and local field or step remain available. There is no second catalogue traversal. |
| F3 — weak PHP callers | The [checked row](probe-choice-boundary.php) rejects a string-convertible object or boolean before conversion. Secondary string-typed fixture helpers can coerce them. Replay it at [C5 selection](#c5-open-question--recovery-of-the-admitted-declaration) and [C6 construction](#assembled-plan-dispatch-checks--c6) when those entries exist. |
| F4 — list shape | The shared resolver checks the target list even on a direct internal call. A string-keyed target map now fails with `target-list-required`. An associative occurrence path and an empty list have separate laboratory reasons. The [choice probe](probe-choice-boundary.php) exercises both shapes. |
| F5 — review metadata | Issue #45 and PR #46 identify the reviewed merge head and this follow-up. The M05 assessment dates provider evidence separately from C2 review. |

The [independent follow-up](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/45#issuecomment-7676777372)
approved `cf8d9adc8d11afdf3eb29ff309da5c99fd6a0779` with zero blocking or
outstanding findings. The reviewer replayed F1–F5, verified the fixes for
F1, F2, F4 and F5, and accepted the F3 replay at the eventual C5 and C6
public boundaries. All 37 lab scripts passed on both PHP 8.3.36 and 8.4.27,
including 242 catalogue mutation controls and 44 choice-boundary controls.
The reviewer also verified the documentation and release gates on that revision.

**Remaining boundaries.** C2 leaves the outer PHP type and public API details
open. C3 verifies [projection lineage](#projection-lineage-and-field-roles-to-verify-in-c3)
and [network roles](#network-context-stability-to-verify-in-c3). C4 reviews
the proposed capability splits in the [complete flow tables](#preliminary-complete-composition-and-intent-bindings--c3c4).
C5 owns [source recovery and catalogue selection](#c5-open-question--recovery-of-the-admitted-declaration).
C6 verifies [actual dispatch](#assembled-plan-dispatch-checks--c6), inspection
and [assembly sizing](#assembly-sizing-follow-up--c6). The symbolic probes
establish structural behavior within their fixtures. Production qualification
and the M05 freeze have separate gates.

### Preliminary complete composition and intent bindings — C3/C4

The following tables specify the other declarations at port level. They are
readable expansions of the grammar, **not additional approved PHP APIs**.
`$name` denotes an input, `@name` a parameter and `step.port` an earlier output;
`derive.node.publicKey` abbreviates the permitted `field` reference. An unlisted parameter or target list in these tables represents zero bindings. The [collection inventory](#collection-presence-in-the-selected-authoring-form) gives the presence and cardinality rules for authored data. Each table row
is one step in execution order.

Ports name semantic connections. The proposed mappings below illustrate how admitted values reach capabilities. For example, dispatch to `ExtendedPublicKeyAdmission::admit` extracts
the admitted request's original key text, definition and policy into its three
arguments. A fixed owned invocation mapping performs this projection; source
data cannot name a PHP class/method or invoke an arbitrary function. Similar
mapping supplies `CkdPublicDerivation` with the complete node and checked path.
Concrete internal helper names remain part of C4 review.

The proposed `public-address` declaration takes one `request` input of type
`admitted-public-request`, has an `encode` step requiring the
`key-hash-address` subcomposition contract, and a `network` parameter of type
`network-definition`. Each admitted intent binds this step directly to one
terminal composition. The operation's raw
request capture preserves original argument types; it performs no decoding
or coercion.
The public method cannot look up a plan using unvalidated caller values.
Its fixed admission prefix validates definition, path, policy and key-text
shape in the documented order. Only then does it select the matching binding
and execute this shared body, whose input is the admitted `request`:

This body is local to the three current policies. Its HASH160 is not a
requirement for other complete policy flows. Names below are local example
identifiers, not reserved executor stages or a topology mandated by C1.

| Step / target | Named inputs and parameters | Output and required meaning |
|---|---|---|
| `admit` / capability `extended-public-key-admission` | `request = $request` | `node`: complete imported node admitted for the request's explicit intent. Internally: checked decode/common metadata, version eligibility, point validity, intent compatibility, in that order. |
| `depth` / capability `remaining-depth` | `node = admit.node`, `request = $request` | `path`: the unchanged request path, checked against this imported node's remaining depth. No HMAC or ECC derivation. |
| `derive` / capability `ckd-public-path` | `parent = admit.node`, `path = depth.path` | `node`: complete final node from exactly that parent and path. No nullable/partial node. |
| `keyhash` / composition `hash160` | `bytes = derive.node.publicKey` | `digest`: HASH160 of that derived compressed public key. |
| `encode` / intent-bound `key-hash-address` | `keyHash = keyhash.digest`; `network = @network` | `address`: selected policy's complete address under the same network binding. |
| `result` / capability `public-address-result` | `request = $request`, `address = encode.address` | `result`: the complete immutable public result; output binding is `result.result`. |

**Representation detail still preliminary:** represent the fixed raw admission
prefix as an operation-contract prelude, referenced by `public-address`, and
the table as its admitted body. Its catalogue entry must show the prelude and
body together; it must not disguise admission as an implicit executor behavior.
The public operation contract binds the raw entry signature to that exact
prelude and body. The body cannot bypass the prelude through a public API.
An alternative is a top-level operation declaration containing both;
that would need an explicit selection construct. This prelude/body boundary
is a substantive C4 discussion point, not a settled exception to inspectability.

Each terminal implements `key-hash-address`: input `keyHash`, parameter
`network`, output `address`. It receives the immutable definition and projects
only the parameter roles it needs. Here `@network.p2pkhVersion` abbreviates
`['field', ['parameter', 'network'], 'p2pkhVersion']`; the other fields follow
the same rule. The catalogue distinguishes `p2pkh-version`, `p2sh-version` and
`segwit-hrp` by role and origin, not merely PHP string shape. Passing the whole
semantic definition keeps the terminal-step contract uniform but exposes more parameters
than each terminal needs; narrower role-specific bundles are an alternative
to discuss under C3. Neither choice permits an arbitrary parameter bag.

| Declaration | Ordered steps, exact input connections and output binding |
|---|---|
| `p2pkh-address` | `payload`: owned `p2pkh-payload(keyHash = $keyHash; version = @network.p2pkhVersion)` returns the 21-byte P2PKH payload. `encode`: delegated `base58check-encode(payload = payload.payload)` returns `address`; export `encode.address`. |
| `nested-witness-address` | `script`: owned `witness-v0-keyhash-script(keyHash = $keyHash)` returns the 22-byte `0014` redeem script. `scripthash`: composition `hash160(bytes = script.script)` returns `digest`. `payload`: owned `p2sh-payload(scriptHash = scripthash.digest; version = @network.p2shVersion)` returns the 21-byte P2SH payload. `encode`: the same `base58check-encode(payload = payload.payload)`; export `encode.address`. |
| `native-witness-address` | `encode`: delegated `segwit-v0-keyhash-encode(program = $keyHash; hrp = @network.segwitHrp)` returns `address`; export `encode.address`. The direct `keyHash -> program` connection is valid only for the selected P2WPKH terminal and the derived-key HASH160 lineage. |

The payload/script constructors own protocol meaning and fixed layout; they
are not configurable byte concatenators or reimplementations of codecs.
The witness-program role is a checked connection, not a standalone executable
conversion. Setup must verify that the source is the derived-key HASH160 bound
to the selected P2WPKH intent, and that the HRP comes from the selected
definition's SegWit role. Runtime checks still reject an invalid digest shape
at the HASH160/encoder boundaries. No extra failure or successful output is
introduced between those boundaries; M06/M07 must challenge this preserved
admission and failure order through the actual validator and executor.

Proposed intent-binding data, with no implicit rows or policy inference:

| Network | Policy | Shared composition | `encode` step target | Parameter projected inside terminal |
|---|---|---|---|---|
| `mainnet` | `p2pkh` | `public-address` | `p2pkh-address` | `version <- network.p2pkhVersion` |
| `testnet` | `p2pkh` | `public-address` | `p2pkh-address` | `version <- network.p2pkhVersion` |
| `mainnet` | `p2sh-p2wpkh` | `public-address` | `nested-witness-address` | `version <- network.p2shVersion` |
| `testnet` | `p2sh-p2wpkh` | `public-address` | `nested-witness-address` | `version <- network.p2shVersion` |
| `mainnet` | `p2wpkh` | `public-address` | `native-witness-address` | `hrp <- network.segwitHrp` |
| `testnet` | `p2wpkh` | `public-address` | `native-witness-address` | `hrp <- network.segwitHrp` |

In the preliminary pair-list notation, the shared `encode` step has
`['target', ['intent', 'key-hash-address']]`. A P2PKH intent row binds it with
`['targets', [[['step', 'encode'], ['composition', 'p2pkh-address']]]]`.
The step ID identifies the existing junction; no separately declared slot or
default target is involved. These tuples illustrate the agreed relationship,
not an accepted C2 authoring syntax.
This local-only target example is incomplete for the agreed nested-binding
fitness requirement. Repeated names such as `encode` in different compositions
must not collide or capture one another. The source format must identify the
intended scope; authors specify occurrence paths as ordered PHP lists of local step identifiers.

Every intent row supplies the shared composition's `network` parameter using
the binding record `[['port', 'network'], ['source', ['network']]]`.
The last column shows the terminal's subsequent projection, not another
intent-record field. At request admission the supplied definition must be
semantically equivalent to that binding's definition; identifier equality alone
does not admit different parameters. Equivalent independent instances remain valid.
No repeated policy implementation exists per network. Selection yields one
resolved plan; all other policy plans remain unexecuted. The future Signet
counter-proof supplies a test-only definition and three analogous bindings
to the same compositions, without expanding the shipped catalogue.

These six rows describe the completed M07 surface. An M06 assembly advertises
only its implemented first policy on both networks and explicitly rejects the
remaining policies. It must validate all bindings it advertises, rather than
claiming all six network/policy combinations with missing providers or lazy failures.
Adding the remaining supported rows is a later implementation increment, not
a runtime fallback or a change to the target semantics.

Receiving has its own raw admission prelude (network, account, index, policy)
and one admitted body, bound to the immutable source and generic operation
at assembly. It has no intent-bound terminal step and takes no caller branch parameter:

| Step / target | Named connections | Output and required meaning |
|---|---|---|
| `select` / capability `account-key-selection` | `request = $request`; source is an explicit assembly dependency | `key`: exact tuple's original serialized key, or missing-mapping failure. |
| `request` / capability `receiving-public-request` | `request = $request`, `key = select.key` | `generic`: raw generic arguments with the same network/policy, selected key and exact `[0, index]`; no decoding or derivation. |
| `generic` / assembly-bound public entry `derive-public-address` | `request = request.generic` | `result`: invoke the same public operation including its full raw admission prelude and selected declared body. No admitted-node shortcut. |
| `result` / capability `receiving-address-result` | `request = $request`, `generic = generic.result` | `result`: complete address and original logical account/branch/index, after checking generic context/path agreement; export `result.result`. |

**Receiving call ownership (joint C2 decision, review item 3).** Authored
steps retain three target categories: `capability`, `composition` and `intent`.
Assembly owns the fixed receiving workflow as inspectable data. The same
connections identify the raw argument origins, bound generic public entry
and result destination for inspection, cycle checks and invocation. The table
above illustrates those connections. Its proposed local capability boundaries
remain for C4. C6 must verify the bound entry and these properties in integrated
assembly, including setup rejection of a cycle and propagation of the original
generic admission failure before receiving result construction. Reopen the C2
choice if the assembly design hides the call or needs a second wiring record
to explain execution.

**Receiving dependency fitness (item 3 evidence).** The
[operation-call probe](probe-receiving-operation.php) compares a restricted authored
operation row resolved at assembly with a complete receiving body built as data
by assembly. Both use the same ordered connections and bound public entry for
inspection, cycle checking and symbolic invocation. Neither maintains a second
dependency list. For account 2 and index 7, both preserve the selected key,
network, policy and exact relative path. A rejected key propagates the original
fixture exception before result construction. Changing only the key connection
changes both the inspected origin and the executed outcome. A synthetic reverse
edge fails setup. Both variants passed on PHP 8.3.36 and 8.4.27.

Assembly can therefore keep the three authored step categories **if it owns the
complete inspectable receiving workflow**. Injecting a callable into opaque
receiving code does not establish these properties. An authored operation row
can also be the sole source of truth when assembly only resolves it. The
trade-off was a second construction path for a fixed workflow versus extending
and restricting the common authored grammar. The approved receiving contract
already needs this edge; arbitrary operation calls have no demonstrated use.
This isolated model assumes trusted entry bindings, a symbolic raw prelude
and complete operation bodies for cycle inspection. It does not exercise the
integrated C2 adapter or qualify a public operation, implementation mapping,
production cycle checker or performance.

The same fixed receiving workflow serves all six tuples. It delegates
selection of the generic body to the same explicit intent table. CKDpub owns bounded iteration over its exact path; this schema adds no loops, branching predicates, retry
instructions or arbitrary operation calls.

### Preliminary semantic admission and execution — C3/C6

The integrated probe indexes every fixture declaration. With an unknown
capability in HASH160, selecting `pair` still succeeds and selecting `hash160`
fails. C6 must verify every advertised binding at assembly before exposing a
usable operation. A successful single-root probe cannot establish that coverage.

When assembly and invocation are available, repeat the [plan view
control](#inspection-views-and-admission-provenance--experiment) through the
supported inspection and invocation paths. Editing a returned view must leave
the originally selected producer observable in the result. C6 owns this
integration check for the [agreed C2 guarantee](#operation-bound-to-admitted-state).
Repeat the [sibling and copied-map controls](#expanded-node-consumption-and-construction-cost)
through the supported dispatcher. Observe both sibling exports and the HASH160
export after inspection data is edited. Verify that invocation obtains its
wiring from the admitted occurrence. The C2 typed reader is one fixture design.

#### Assembled plan dispatch checks — C6

At each supported construction route, repeat the [F3 weak-caller case](#independent-review-and-follow-up)
before an operation can be invoked. The fixture `ProbeBoundPlan` accepts a
string-convertible root from a weak caller even though the checked row rejects
that object. Retest the actual PHP signature when assembly is available.

Once the supported assembly, inspection and dispatcher exist, repeat the
[assembled plan controls](probe-assembled-plan.php) through those entries.
Reject reversed dependent HASH160 steps at admission. After editing the
inspection view, observe the actual dispatch order of the independent
siblings and the producer of each named export. Their returned values alone
cannot establish the visit order. A separately admitted declaration that
exchanges the exports must produce the revised mapping while the original
operation retains its own. If a concrete internal handoff passes the plan
separately and could accept edited collections, compare a dedicated plan
type at that handoff against retaining the bound state in the operation.

#### Projection lineage and field roles to verify in C3

When evaluating the C3 checker, repeat two [structurally admitted mutations](probe-resolved-projection.php)
through semantic setup. Change only the public-key source from `derive.node` to
`admit.node`, then independently change only the P2PKH payload version field
from `p2pkhVersion` to `p2shVersion`. Both selections exist. Setup must reject
each for the violated lineage or role before invocation, including a role
fixture with equal parameter values. The unmodified bindings must pass these
checks. C2 demonstrated that a readonly projection preserves either initial
choice and prevents later writes. The [required relations](#proposed-admission-passes-and-invocation)
remain the basis for C3 to decide and verify the checking mechanism.

#### Network context stability to verify in C3

When evaluating a complete network definition or a narrower parameter bundle,
check the concrete candidate before accepting it as the context of a resolved
parameter. The [C2 experiment](#root-parameter-reference-experiment) uses a
string marker. With a mutable object, PHP allows a second reference to change a
member even when the binding holds the object in a readonly property.

For the P2PKH case, bind the context, retain any source reference available to
the supplier, then attempt to change `p2pkhVersion` through that reference.
Read the projected version from the existing binding. It must still return the
admitted value. If the candidate exposes an object to a reader, exercise that
access path too. Apply the control to the actual value and its construction
path. The outcome determines whether that candidate preserves the C2
immutability guarantee. The choice of provisioning surface remains with C5.

#### Assembly sizing follow-up — C6

Before qualifying assembly, once a representative construction path exists,
measure the catalogues and plans built together for the intended workload.
Use the [address route set baseline](#address-route-set-assembly-baseline) as
the structural comparison. Repeat with the actual advertised catalogue,
definition and provider provisioning, and the intended assembly frequency and
target environment. Compare reading the source once per assembly with reading
it per route when the assembly owns the same source across routes. Establish
the operational latency and memory allowance with the consuming deployment.
Record expanded occurrence count, occurrence-path depth, total assembly time
and peak heap. Include the [repeated-child control](#invocation-cost-and-expanded-plan-size--experiment):
20 authored steps produced 1,024 expanded nodes, while the eight reference
plans contained 2–11. The timing table measures comparison of already built
arrays and cannot supply an assembly budget. If representative workloads have
many unreferenced capability ports, compare declared, constructed and retained
origins using the [output construction experiment](#output-construction-during-resolution--experiment).
Distinguish ports per producer, distinct ports referenced and total bindings.
Repeat the [single wide producer control](#one-capability-with-many-output-ports)
alongside representative admission before revising the construction point.
For ignored composition exports, use the [separate child workload](#validating-an-unused-child-export-before-constructing-its-record).
If a representative root has many unused inputs or a binding assembly budget
emerges, repeat the [root input construction counts](#root-input-assembly-cost-follow-up)
and measure the effect on full admission before revisiting the construction point.

Use the measured workload and the target environment to decide whether a
resource limit is warranted, its unit, threshold and enforcement point. A
limit intended to bound peak allocation must take effect during or before
the allocation it protects. No numeric ceiling has been agreed. Revisit
earlier if a binding memory or latency budget emerges or a concrete C2 layout
choice materially changes expansion cost.

#### Proposed admission passes and invocation

Propose three admission passes followed by one execution rule:

1. **Source shape and references:** validate all records and duplicates before
   normalization; resolve catalogue references and intent-target bindings, reject cycles,
   missing/extra ports, forward references and unavailable required bindings.
   No cryptographic/codec work occurs. Check every shipped intent binding,
   not merely the first request's branch.
2. **Operation semantics:** check the resolved connections against the owned
   operation contract. Check each prelude, full-node and depth dependencies,
   selected terminal's protocol meaning and exact parameter roles, and result
   context. Reject unused executable steps and extra branches as well as
   missing steps. Contract labels alone never pass this gate.
3. **Explicit assembly:** bind one implementation per required lower contract
   and check its required environment. Bind the receiving source separately;
   its eager admission may invoke providers, as specified below. Return the
   immutable usable operation only after every required gate succeeds. No
   partially configured operation is returned. A generic-only assembly does
   not need an account source; receiving reuses an already valid generic one.
4. **Invocation:** preserve raw arguments, run the documented prelude, select
   the resolved binding, allocate a fresh private frame, and execute its steps
   synchronously. Publish a step's outputs to that frame only after successful
   return and boundary checks. A subcomposition must finish before the next
   step; no speculative, parallel or unselected work is scheduled. Expose only
   the final immutable result after complete success.

The semantic validator can remain bounded to known producers and consumers.
For example, retain these relations as private loaded-plan metadata, not as
caller-writable labels or a public generic type system:

| Produced value | Relation that the consuming connection must establish |
|---|---|
| `depth.path` | The same request path, checked against `admit.node`, not another node of the same depth. |
| `derive.node.publicKey` | Projection from the complete result of exactly `ckd-public-path(admit.node, depth.path)`, never the imported key or a separately supplied 33-byte string. |
| `keyhash.digest` | Exactly SHA-256 then RIPEMD-160 of that projection, with binary outputs. |
| `scripthash.digest` | Exactly HASH160 of the witness-v0 key-hash script built from that same `keyhash.digest`; not the key hash relabeled as a script hash. |
| Terminal parameters and result | Values from the selected definition's correct roles; address and returned coordinates belong to the same admitted request. Equal version bytes or hash widths do not establish this relation. |

Catalogue entries own these compatibility/lineage rules. Unfold known
subcompositions for checking while retaining their reusable declaration
identity; do not duplicate their behavior in a second handwritten executor.
This is a finite validation proposal, not a claim of a general theorem prover.
The exact division between reusable contract metadata and small owned
validators still needs implementation feasibility review. The validator
must not grow into a second address-generation implementation.

At runtime, actual capability arguments/results still undergo their promised
checks. Static lineage proves intended connections, not that a defective
provider computed the right point/hash/address. No extra encode/decode
round trip is introduced to pretend otherwise. Independent expected values
and real-provider replacement tests remain necessary.

When any stage throws, unwind this invocation and its callers immediately.
The frame cannot yield a public partial result, and result constructors have
not run if their predecessors failed. The executor does not catch an owned
failure to replace its reason, switch a binding or resume. Vendor failures
are normalized in the selected adapter before reaching it. Setup data failures
use `INVALID_DEFINITION`; source and environment/provider failures retain the
meanings below. There is no `on_error`, nullable address or default output in
the schema. Aborting guarantees no subsequent library stage, not rollback of
arbitrary provider side effects or memory erasure; no persistent writes or
application callbacks are introduced by this assembly.

**Unresolved failure-design consequence:** the earlier reason enum covers
caller/configuration faults and delegated provider/environment failures, but
does not explicitly classify an unexpected defect in the owned interpreter or
result construction. A candidate refinement is an owned `INTERNAL_FAILURE`
reason with the same fixed-message/no-previous containment, preserving already
owned exceptions while containing unexpected implementation exceptions at the
operation boundary. This is not selected or added to the earlier enum by this
draft. Resolve it under C6 before freeze; do not silently blame a caller or a
provider for an owned-code defect, leak vendor details, or resume execution.

### Preliminary challenge cases and limits

These are design checks and proposed downstream tests, **not executed results**.
They identify where the model should fail and what the eventual validator and
executor must demonstrate in addition to the existing acceptance list.

| Mutation or fault | Required outcome and responsible gate |
|---|---|
| Bind P2SH payload's `scriptHash` directly to `keyhash.digest` | Setup semantic rejection despite both being 20 bytes. |
| Hash `admit.node.publicKey` instead of `derive.node.publicKey` | Setup lineage rejection; a valid hash of the wrong key cannot satisfy the operation. |
| Use the P2PKH network field for the P2SH terminal | Setup role rejection even in a fixture with equal byte values. |
| Bind P2WPKH's program input to an unrelated 20-byte digest or wrong-HRP role, or insert a pass-through `program` execution step | Setup semantic/role or extra-step rejection; the direct connection is restricted to the derived-key HASH160 and selected SegWit HRP. |
| Duplicate an intent row, bind an incompatible terminal to `encode`, or create a recursive subcomposition | Setup rejection before provider work; no first-row-wins or lazy repair. |
| Add an unused step that executes another policy or validates the point before version eligibility | Reject extra execution or the broken admission contract. Internal key-admission order also needs mixed-invalid runtime tests; the loader cannot prove adapter code from a label. |
| Resolve an independent synthetic policy root with compatible shared resources | Validate and execute it through the same setup/execution mechanism without the current key-hash root, a fake key hash, hidden policy dispatch or candidate impersonation. Reject an incompatible root/input before invocation. No public P2TR admission is added. |
| Fail key admission, depth, a first/middle/final CKDpub edge, hash or encoder | Preserve the documented reason; observe no later stage, other policy/provider/index, or result construction. Instrument inside cohesive capabilities as well as at composition steps. |
| Fail exact receiving lookup or the generic call | No alternate tuple/key; generic admission never runs after failed lookup, and receiving result construction never runs after failed generic derivation. |
| Return a plausible but wrong digest/address from a provider | May pass runtime shape checks; independently anchored qualification must expose it. Do not claim static schema validation catches it. |
| Supply equivalent reordered definitions, then mutate the caller's source arrays | Equivalent bindings and results, with no retained alias changing the admitted plan. Reordering steps remains a different declaration and is checked separately. |

### Exploratory reuse fitness challenges — outside PIP-0003 delivery

These checks support the composition direction; they add no admitted policy,
network, algorithm implementation or selected provider. All fixture plans are
symbolic. Actual schema validation, semantic lineage, provider behavior,
cryptographic/codec correctness and O06 precedence need their own qualification.

| Evidence | Observed result and exact limit |
|---|---|
| [Terminal-junction comparison](probe-terminal-junction.php) | Named-slot and direct binding each admit six intents and reject 11 invalid fixtures, with selected-route/abort traces. A slot adds an identifier without an extra demonstrated guarantee at this local junction; direct binding is agreed. No C2 syntax or general slot ban follows. |
| [Divergence probe](probe-bitcoin-policy-divergence.php), earlier fixtures | Six reconstructed flat plans preserve normalized producer/input/parameter/export graphs and deterministic token results under nested reorganization. An eight-intent extension preserves those six plans exactly; 48 injected failures stop at exact prefixes and 15 invalid fixtures fail setup. The baseline uses an exploratory earlier frontier, not the old flat shape unchanged. |
| Same probe, name/depth/scope | Renamed steps and additional early/middle/late selection layers retain capability sequences. Repeated sibling occurrences retain independent bindings and exported origins; missing bindings cannot borrow a sibling target. No hard-coded stage names or fixed depth in the compiler/execution routine. Occurrence-path authoring is experimental. |
| Same probe, neutral recurrence | Five plans across four roots reuse resources before/after divergent work, including a differently shaped operation with no Bitcoin shell. Twenty exact-prefix aborts and two incompatible semantic reuse rejections pass. These are not Ethereum/Cardano/Solana models. |
| Same probe, independent Bitcoin policy roots | Delete the old common root and both selected inner routes. The same compiler resolves eight complete-flow plans with equal normalized graphs/token results, 48 further exact-prefix aborts and two incompatible root/input rejections. The shared public-derivation grouping is illustrative C4 material; it does not combine its responsibilities into one capability. |

The preserved graph/token equality checks wiring, not independently correct
protocol results. The fixture's hypothetical admission does not bypass actual
O02. Its `hash-fixture` is the final derived-key **address** hash boundary,
not a trace of hashes inside CKDpub.

### Synthetic terminal-junction comparison — C1 decision evidence

The comparison's scope is the delivered policies' single local `encode`
junction. Both candidates keep the same semantic input, network binding and
terminal contracts; direct binding identifies the already-declared step instead
of introducing another slot name. Duplicate bindings remain observable until
validation, no prefix/default selects intent, and failure never chooses another
terminal. The [initial interim record](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/41#issuecomment-6390789895)
and [full comparison at the pre-consolidation revision](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/0c3f533af4a02a3336047f7bba82d8d4e660c9e4/docs/pips/PIP-0003/M05/PHP-CONTRACTS.md#synthetic-terminal-junction-comparison--c1-decision-evidence)
retain the exploratory detail. This settled C1's local relation, not C2 syntax.

### Bitcoin policy divergence counter-proof — research evidence

Taproot's post-derivation route consumes a constructed output key and uses
witness-v1/32 Bech32m, rather than the final derived-key HASH160 address input.
[BIP341](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0341.mediawiki)
and [BIP350](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0350.mediawiki)
anchor that challenge. [BIP86 vectors](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0086.mediawiki#test-vectors)
use xpub, while initial [O02](../M02/M02-PROTOCOL.md#o02--version-network-and-policy-compatibility)
admits xpub only for P2PKH. A correct future route alone cannot enable the full
operation; the admission/provenance contract still needs review. Version bytes
cannot prove account ancestry.

<details>
<summary>View the current O02 rejection and future admission gate</summary>

![Current O02 rejects a future P2TR request; future compatibility needs its own reviewed contract](diagrams/taproot-admission-counterexample.png)

</details>

Bitcoin Cash needs an independent flow with its own admitted context and
CashAddr parameters. Compatible key-hash-producing resources can be shared;
[CashAddr](https://github.com/bitcoincashorg/bitcoincash.org/blob/3e2e6da8c38dab7ba12149d327bc4b259aaad684/spec/cashaddr.md)
encoding remains delegated and unqualified in this slice. Shared byte widths
or matching version bytes do not establish shared admission semantics.

![Independent Bitcoin and Bitcoin Cash declarations reference compatible resources, without transferring execution between candidates](diagrams/independent-candidate-resource-reuse.png)

Dashed arrows above mean resource references, not flow transfer. Independently
justified neutral subcompositions may be reused; local components need not be
extracted merely to make candidates appear similar.

The test-only Signet profile reuses testnet address parameters and unchanged
composition behavior. Equal key/path/policy/encoding inputs yield equal address
text, while the explicit result context remains distinct. It does not infer
chain provenance or add Signet support; see [M02's future-profile counter-proof](../M02/M02-PROTOCOL.md#o02--version-network-and-policy-compatibility).

<details>
<summary>View testnet / test-only Signet parameter reuse</summary>

![Testnet and test-only Signet reuse one composition with equal encoding inputs and distinct admitted context](diagrams/parameter-variation-fitness.png)

</details>

<details>
<summary>View the neutral resource-reuse counter-proof</summary>

![Neutral independent roots reuse common resources before and after their own middle work](diagrams/resources-after-divergence.png)

</details>

The neutral recurrence view shows alpha's two selectable middle routes and
beta/gamma's independent roots. Common resource names denote separate invocations
with each flow's own values; arrows stay within that flow. Delta's different
root shape is covered by the probe rather than forced into this picture.
Sharing code/resources does not promise shared instances, cached outputs or
mutable execution state. Each throw aborts only its invocation and callers,
without later stages or a successful partial result.

Reproduce from the repository root with PHP 8.3+:

```sh
php docs/pips/PIP-0003/M05/probe-terminal-junction.php
php docs/pips/PIP-0003/M05/probe-bitcoin-policy-divergence.php
```

Earlier names/depth dispatch and the mandatory shared Bitcoin root were
exploratory candidates, not current requirements. Their exact history remains
in [the original probe at `03c6a2b`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/03c6a2b/docs/pips/PIP-0003/M05/probe-bitcoin-policy-divergence.php),
[the superseded shared-root proposal at `0c3f533`](https://github.com/lucas-rosa95/paycrypto-me-primitives-php/blob/0c3f533af4a02a3336047f7bba82d8d4e660c9e4/docs/pips/PIP-0003/M05/PHP-CONTRACTS.md#earlier-shared-root-decomposition--superseded)
and [Issue #41](https://github.com/paycrypto-me/paycrypto-me-primitives-php/issues/41).
C1 closure approves the independent-flow relationships and bounded evidence;
the [C2 handoff](#remaining-joint-work) records later decisions and the outstanding C3–C6 checks. Future capabilities still need qualification.

### Extended-public-key-to-address fitness — contract cross-check

**Review scope (2026-10-28):** the user's expanded diagram starts from serialized
extended public keys rather than already-derived points. It exposes admission,
path handling, CKDpub, full-node metadata and address construction. It is useful
counter-proof input, not an approved diagram to implement unchanged. The
following interpretations apply existing M02 O01–O06 decisions; they add no feature,
provider qualification or new C1 approval gate. This cross-check preceded C2.

| Expanded diagram element | Required interpretation or correction | Existing basis |
|---|---|---|
| Invalid CKDpub child → try the next index | Replace with operation failure at the exact requested index. If the left scalar is at/above the curve order or the child is infinity, abort without another index, later path level, address or partial result. A zero left scalar remains valid and still updates the child metadata. | [M02 O01](../M02/M02-PROTOCOL.md#o01--public-derivation-and-invalid-children). BIP32 describes advancing; the accepted Primitives contract deliberately makes that a separate consumer request. |
| “xpub” for every input context | Use “serialized extended public key” when naming the general family. Under current O02, mainnet P2WPKH admits the zpub version, not literal xpub; BIP84 specifies zpub/vpub. BIP86 publishes xpub vectors, but current P2TR admission remains unsupported. Bitcoin Cash needs its own future admission context, not Bitcoin's allowlist. | [M02 O02](../M02/M02-PROTOCOL.md#o02--version-network-and-policy-compatibility), [BIP84 versions](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0084.mediawiki#extended-key-version) and [BIP86 vectors](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0086.mediawiki#test-vectors). |
| Define change/index after decoding | Generic derivation receives an explicit nonempty relative path; it does not choose a wallet branch. The receiving entry point always supplies `[0, index]`; change branch `[1, index]` is expressible through the generic operation, not a new receiving option. Preserve raw request checks before decode and remaining-depth checks after imported-node admission, before HMAC/derivation. | [M02 O03–O06](../M02/M02-PROTOCOL.md#o03o06--minimal-operation-boundary) and the [proposed concrete validation order](#failure-contract-and-validation-order). |
| Derived child represented only as public point K | Preserve the complete derived node: key, chain code, version/context and metadata including depth, immediate-parent fingerprint and child number. Each new child number equals the requested component; successful result context retains the exact requested relative path. | [M02 O01](../M02/M02-PROTOCOL.md#o01--public-derivation-and-invalid-children) and [complete-node connections](#concrete-flow-and-semantic-connections). |
| One common decode/validation block for BTC and BCH | Shared checked codecs and curve facilities do not establish shared admission semantics. A flow must explicitly apply its own admitted definition, version/intent compatibility and ordered failures; matching serialization bytes cannot infer protocol, policy or ancestry. Reuse a larger admission composition only where its full contract is compatible. | [M02 O02](../M02/M02-PROTOCOL.md#o02--version-network-and-policy-compatibility) and the [agreed independent-flow direction](#independent-policy-flow-declarations--agreed-c1-direction). |

**A deeper reuse point:** the complete BIP32 derivation resource uses HASH160
of the immediate parent's compressed public key to form its four-byte parent
fingerprint. That work can occur while deriving a key for a future Taproot
address. It is distinct from HASH160 of the final derived key used as an
address input by P2WPKH/P2PKH. “Taproot does not use the key-hash address route”
therefore must not be read as “the entire extended-key-to-Taproot operation
never uses HASH160.” [BIP32 key identifiers and serialization](https://github.com/bitcoin/bips/blob/100ba872c808946155b1eeb8c4568058f2eea0a7/bip-0032.mediawiki#key-identifiers)
provide the fingerprint basis; [M02 O01](../M02/M02-PROTOCOL.md#o01--public-derivation-and-invalid-children)
already requires that metadata. The probe's `hash-fixture` marker represents
the final derived-key address hash only; it does not expose or execute CKDpub
internals. Its P2TR trace cannot establish the absence of hashes inside derivation.

The Taproot tagged hash and ordinary SHA-256 within HASH160 can also reference
the same qualified SHA-256 resource, while preserving different messages,
contracts and outcomes. Shared curve machinery likewise does not make BIP32
child construction and Taproot output-key construction the same semantic
operation. Their responsibilities and invalid-result handling stay explicit.
None of these observations requires every algorithm call to become a declared
flow step; concrete granularity remains governed by the C4 responsibility criteria.

The expanded picture strengthens the existing architectural direction:
independent complete flow declarations may reference compatible resources
throughout their own chains, including internal derivation resources. Common
boxes summarize reusable behavior applied to separate values; they do not join
accounts, execution state or flow declarations into one mandatory root. Source
account ancestry is a provisioning assertion, not something version bytes or
historical depth can prove. No private or newly hardened derivation is added.

This cross-check does not run a full Taproot or CashAddr chain. The symbolic
probe and earlier M03/M04 real-provider research retain their recorded scopes;
actual assembly, semantic lineage and independently anchored complete results
remain downstream obligations. The supplied external diagram's retry behavior was a transcription of BIP32,
not a request to revise O01. The corrected admission/derivation view below
uses the accepted no-advance contract.

### Visual counter-proofs for joint review

The eight figures are embedded at the relevant contract or fitness discussion.
MMD is editable structure, SVG preserves detailed text, and PNG supports visual
inspection. Boxes do not mandate PHP classes or one capability per box. Branches
show alternative bindings, not concurrent policies; shared-resource references
do not join execution data. Textual decision status takes precedence over color.

| View | MMD | SVG | PNG |
|---|---|---|---|
| Assembly and invocation | [MMD](diagrams/composition-lifecycle.mmd) | [SVG](diagrams/composition-lifecycle.svg) | [PNG](diagrams/composition-lifecycle.png) |
| Admission and exact derivation | [MMD](diagrams/admission-and-exact-derivation.mmd) | [SVG](diagrams/admission-and-exact-derivation.svg) | [PNG](diagrams/admission-and-exact-derivation.png) |
| Three current Bitcoin policies | [MMD](diagrams/bitcoin-current-policy-flow.mmd) | [SVG](diagrams/bitcoin-current-policy-flow.svg) | [PNG](diagrams/bitcoin-current-policy-flow.png) |
| Independent policy flows | [MMD](diagrams/taproot-policy-divergence.mmd) | [SVG](diagrams/taproot-policy-divergence.svg) | [PNG](diagrams/taproot-policy-divergence.png) |
| Future P2TR admission gap | [MMD](diagrams/taproot-admission-counterexample.mmd) | [SVG](diagrams/taproot-admission-counterexample.svg) | [PNG](diagrams/taproot-admission-counterexample.png) |
| Bitcoin Cash independent reuse | [MMD](diagrams/independent-candidate-resource-reuse.mmd) | [SVG](diagrams/independent-candidate-resource-reuse.svg) | [PNG](diagrams/independent-candidate-resource-reuse.png) |
| Signet parameter variation | [MMD](diagrams/parameter-variation-fitness.mmd) | [SVG](diagrams/parameter-variation-fitness.svg) | [PNG](diagrams/parameter-variation-fitness.png) |
| Reuse after divergence | [MMD](diagrams/resources-after-divergence.mmd) | [SVG](diagrams/resources-after-divergence.svg) | [PNG](diagrams/resources-after-divergence.png) |

<details>
<summary>Diagram rendering and reproducible artifacts</summary>

Each adjacent MMD/SVG/PNG set is synchronized to its source revision. Five
sets retain their 2026-10-27 exports; the independent-policy view and
two lifecycle/admission views use 2026-10-28 sources. All use the local
`mermaid` MCP tool
`generate_mermaid_diagram`, `theme: default`, `backgroundColor: white` and
`outputType: svg`. The configured server image is pinned at
`sha256:8f1217b11502db25c34b05633bf9e338764f99724536ef5e3e49541a73e853c1`;
its package version is 0.2.1 and Mermaid is 11.12.0.

Sources disable HTML labels. The repository's
[artifact exporter](../../../../tools/skills/diagram-artifacts/scripts/export_artifacts.py)
finalized native-text SVGs with explicit dimensions, preserved spacing and a
white canvas, then rasterized them using `rsvg-convert` 2.63.2 at 1280 pixels
wide. `pngquant` 3.0.3 used quality 90–100, speed 1, no dithering, stripped
metadata and skip-if-larger. Palette quantization is lossy; SVG and MMD retain
the detailed representation. Each final PNG was visually inspected after
independent librsvg rendering for labels, arrowheads, grouping and correspondence
with its source. These tools are documentation facilities, not consumer
dependencies. Rendering success does not establish protocol correctness.

| Diagram basename | PNG dimensions | Fresh raster to optimized PNG |
|---|---|---|
| `bitcoin-current-policy-flow` | 1280 × 2031 | 250.7 → 75.0 KiB |
| `taproot-policy-divergence` | 1280 × 1399 | 216.8 → 63.8 KiB |
| `taproot-admission-counterexample` | 1280 × 1414 | 247.4 → 74.9 KiB |
| `independent-candidate-resource-reuse` | 1280 × 696 | 126.2 → 39.2 KiB |
| `parameter-variation-fitness` | 1280 × 1800 | 277.7 → 85.8 KiB |
| `resources-after-divergence` | 1280 × 1133 | 150.2 → 46.1 KiB |
| `composition-lifecycle` | 1280 × 2321 | 347.6 → 105.7 KiB |
| `admission-and-exact-derivation` | 1280 × 3777 | 445.5 → 137.0 KiB |

To regenerate, send an entire adjacent `.mmd` source to the same MCP tool,
save its returned native-text SVG outside the repository as a raw export,
then run from the repository root:

```sh
python3 tools/skills/diagram-artifacts/scripts/export_artifacts.py \
  /tmp/diagram-raw.svg --output-dir docs/pips/PIP-0003/M05/diagrams \
  --stem diagram-basename
```

Use the exact source basename and repeat visual inspection. Historical M01
diagrams describe their original draft and were not modified by this increment.

</details>

## Entry points and results

Proposed entry-point signatures; namespace placement remains open under the
capability responsibilities above (`Bitcoin\Address` was the initial sketch):

```php
final class DerivePublicAddress
{
    public function derive(
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        mixed $network,
        mixed $policy,
    ): PublicAddressResult;
}

final class DeriveReceivingAddress
{
    public function derive(
        #[\SensitiveParameter] mixed $account,
        #[\SensitiveParameter] mixed $index,
        mixed $network,
        mixed $policy,
    ): ReceivingAddressResult;
}
```

These are signature sketches, not loadable class declarations. The methods
accept the values described below and return a complete result or throw
`Failure\PrimitivesException`. They do not return an error object, `false`,
`null`, a partial address or a partial path. All arguments are required;
receiving has no branch/path argument. PHP call-syntax errors such as missing
arguments or an unknown named argument occur before method entry; they are
not provider failures or successfully admitted requests.

`mixed` deliberately preserves the original value at raw admission. An `int`
parameter can coerce a weak caller's numeric string, boolean or float before
the method can reject it. PHPDoc will describe the accepted value shapes for
tools; runtime checks establish them. Do not accept `Stringable`, iterators,
path strings, automatic case conversion or defaults as alternate input forms.

| Argument | Accepted representation and meaning |
|---|---|
| `extendedPublicKey` | A PHP string of 1–160 bytes, unchanged, containing the serialized public extended key. The 160-byte pre-decode resource bound retains the exercised research bound; it does not relax the exact decoded 78-byte structure or checksum. No trimming, private-to-public conversion or prefix inference. |
| `relativePath` | A PHP list of 1–255 actual integers, each `0..2147483647`. No sparse/associative array or coercion. Copy validated scalar elements into an owned list. The global count bound is a proposed request-resource guard; the tighter `count <= 255 - importedDepth` check follows key compatibility. |
| `account`, `index` | Separate actual PHP integers in `0..2147483647`, including zero. The account selects a provisioned mapping; it does not request hardened derivation. The index is attempted exactly once at the final edge. |
| `network` | An immutable `NetworkDefinition` produced by the validated definition loader for the admitted catalogue. Initial public profiles are `mainnet` and `testnet`. The object carries parameters and identifier, with no behavioral methods or provider selection. |
| `policy` | An exact PHP string: `p2pkh`, `p2sh-p2wpkh` or `p2wpkh`. Wrong type is malformed input; another string is unsupported intent. No policy is inferred from the key. |

`PublicAddressResult` is a final immutable value with read-only properties:
`string $address`, `string $network`, `string $policy`, and
`array $relativePath` documented as `non-empty-list<int>`. The path equals the
requested list exactly. `network` is the validated context identifier, not a
claim about cryptographically authenticated chain provenance.

`ReceivingAddressResult` is a final immutable value with read-only properties:
`string $address`, `string $network`, `string $policy`, `int $account`,
`int $branch` (always zero), and `int $index`. It does not reuse a generic path
field for logical account coordinates. Its successful address equals a direct
generic call with the selected key and `[0, index]`. Neither result retains the
input key, chain code, provider object, diagnostic payload or allocator state.
There is no implicit string/JSON serialization contract; consumers access the
documented properties and choose their own transport representation.

For the initial policies, the generic operation executes the selected
validated key-hash declaration. Other qualified complete flows may be bound
by explicit intent under the agreed architecture. Its entry-point
class does not replace that declaration with a hard-coded per-coin flow. The
receiving operation is wired with one immutable account-key source and that
same generic operation.
It contributes request admission, exact mapping selection and result
coordinates, not a second derivation or address algorithm.

## Definitions and immutable provisioning

PHP lists of field/value pairs are the current provisioning candidate, not a
requirement for the final authoring syntax or the composition schema. A
duplicate field must remain observable before normalization; an associative
array or JSON object that has already overwritten duplicate keys cannot prove
their absence. The loader accepts data already in memory and performs no file,
network, database or application-container lookup.

Proposed `NetworkDefinitions::fromEntries(mixed $entries): NetworkDefinitions`
takes a list of definition rows, each a list of exact two-element field/value
pairs. A mainnet row is:

```php
[
    ['identifier', 'mainnet'],
    ['p2pkhVersion', '00'],
    ['p2shVersion', '05'],
    ['segwitHrp', 'bc'],
    ['publicVersions', [
        ['0488b21e', 'p2pkh'],
        ['049d7cb2', 'p2sh-p2wpkh'],
        ['04b24746', 'p2wpkh'],
    ]],
]
```

Version strings here are exact lowercase hexadecimal with widths two/eight;
conversion to one/four binary bytes uses PHP facilities after shape validation.
The semantic view exposes bytes, not a raw configuration dictionary. All five
fields are required exactly once; every public-version entry is an exact pair.
Reject unknown fields, duplicate identifiers/fields/versions, non-list input,
wrong types/widths and mismatched profile parameters. Reordered equivalent
fields/version entries remain equivalent. Neither configuration order nor
matching HRP/address bytes establishes profile identity.
The unique-version restriction here belongs to the exact initial O02 profiles;
it must not be presented as a universal version-to-policy cardinality. The
[Taproot admission counterexample](#independent-policy-flow-declarations--agreed-c1-direction)
requires an explicit future compatibility decision before this representation
could be broadened. This proposal does not admit overlapping relations now.

The loader uses an explicit data catalogue of admitted profiles, initially
the exact M02 mainnet/testnet values and six version/policy pairs. The initial
public loader does not accept a caller-supplied expanded catalogue or a
`testMode` flag. The lower loader/composition qualification can supply a
test-only catalogue admitting Signet under a separate identifier, with the
same testnet parameters and unchanged algorithms. Such fixture wiring does
not add Signet to the shipped public catalogue. A profile with changed
behavior cannot enter merely by adding constants to the data catalogue.

`NetworkDefinitions::get(mixed $identifier): NetworkDefinition` accepts an
exact string identifier and returns its immutable view; wrong type is
malformed input and an absent identifier is unsupported intent. The initial
standard assembly provisions both mainnet and testnet definitions explicitly.
`testnet` means the shared address-parameter profile; it does not distinguish
testnet3, testnet4 or Signet consensus rules.

Proposed `AccountPublicKeySource::fromEntries(mixed $entries,
NetworkDefinitions $definitions, ExtendedPublicKeyAdmission $admission):
AccountPublicKeySource` takes a list of mapping rows. Each row contains
exactly one of each field below, again as field/value pairs:

```php
[
    ['network', 'mainnet'],
    ['policy', 'p2wpkh'],
    ['account', 0],
    ['extendedPublicKey', 'the provisioned account-level zpub text'],
]
```

The example key text is a placeholder, not a valid fixture. Provisioning is
**eager and atomic**: validate all row shapes, duplicate fields and duplicate
network/policy/account tuples before any key-provider work; then validate
each serialized key's structure, version, point and intent using the same
admission capability as generic derivation. Duplicate tuples fail even when
their key texts agree. Only a fully validated source is returned; an unrelated
bad row cannot remain latent inside an accepted source. An empty list is a
valid empty source and every lookup then reports a missing mapping.

Store an owned scalar snapshot of each validated key text and tuple. An
associative lookup index may be built only after duplicate detection. Account
is an integer field value, never inferred from an array key that PHP may have
coerced. Retain the original serialized key so receiving calls the actual
generic operation with that key, including its usual admission boundary.
Do not substitute a prevalidated-node fast path with different failure rules.

`AccountPublicKeySource::keyFor(mixed $network, mixed $policy,
mixed $account): string` checks the same network/policy/account shape rules
and returns the one exact key. Missing tuple throws `MISSING_ACCOUNT_MAPPING`; it never returns
`null`, guesses another key or selects by matching encoding parameters alone.
Lookup verifies semantic definition equivalence with the provisioned network
context, not object identity or source-field order. A conflicting definition
throws `INVALID_DEFINITION` and cannot borrow an existing mapping merely by reusing its identifier.

Malformed, unsupported or incompatible provisioned data throws
`INVALID_ACCOUNT_SOURCE` during construction. A provider/environment failure
during construction retains that failure category; do not blame source data
for unavailable or malfunctioning machinery. The source does not impose a
fixed BIP44 depth or infer account ancestry. Provisioning is responsible for
the asserted account-level binding. The generic operation checks the selected
key's remaining capacity for `[0, index]` at request time; a depth failure has
the same meaning as the direct generic call.

Immutable construction must rebuild nested scalar arrays rather than retain
caller references. PHP `readonly` prevents assigning the property but does
not detach references inside an input array. Views have no mutators or
public unvalidated construction path. Serialization/unserialization must not
be an alternate admission path; reject reconstruction that bypasses the
loader. Hostile reflection or modified runtime code is outside this API's
integrity guarantees. No source can contain callbacks, provider instances,
executables, live references to mutable consumer objects or fallback rules.

## Failure contract and validation order

Propose a single final owned `Failure\PrimitivesException` extending
`\RuntimeException`, with `public readonly FailureReason $reason` and
`FailureReason: string` as the stable machine-readable category. For most failures the preliminary constructor takes
only the category and uses its fixed text, code zero and no previous exception.
For missing or duplicate occurrence bindings at setup, the C2 agreement above
requires a read-only specific reason and a message locating the declaration,
root and occurrence. The proposed general category for both is
`INVALID_DEFINITION`. The concrete PHP signature and representation of the
general category remain open. The containment proposal excludes vendor
messages, arbitrary input context and a previous `Throwable`. The enum avoids a
class for every failure while preserving meaningful caller handling.

| `FailureReason` case/value | Meaning |
|---|---|
| `MALFORMED_INPUT / malformed_input` | Wrong original PHP type or malformed serialized public-key envelope, metadata or recognized-version public point. |
| `UNSUPPORTED_INTENT / unsupported_intent` | A well-typed network/profile or policy name is outside the admitted set. |
| `UNSUPPORTED_VERSION / unsupported_version` | A checksum-valid 78-byte envelope with valid common metadata carries an unknown, private or multisignature version. Point interpretation has not occurred. |
| `INCOMPATIBLE_INTENT / incompatible_intent` | An admitted public key's version/policy/network meaning conflicts with the explicit validated intent. |
| `PATH_BOUNDS / path_bounds` | Empty/non-list path, non-integer or out-of-range path/account/index, proposed global path count bound, or insufficient remaining BIP32 depth. |
| `INVALID_CHILD / invalid_child` | At the exact attempted edge, HMAC left half is at/above the group order or delegated tweak confirms infinity. No child/address is emitted. |
| `INVALID_DEFINITION / invalid_definition` | Parameter/composition/binding schema, duplicate data, provenance catalogue or semantic invariants fail. Composition/binding admission occurs at setup; a conflicting supplied definition also fails at request/source lookup. |
| `INVALID_ACCOUNT_SOURCE / invalid_account_source` | Provisioned rows contain malformed/duplicate/unsupported/incompatible mapping data. |
| `MISSING_ACCOUNT_MAPPING / missing_account_mapping` | No key exists for the exact admitted network/policy/account tuple. |
| `ENVIRONMENT_FAILURE / environment_failure` | A required PHP facility, algorithm, integer width or selected provider dependency is unavailable at its setup/use gate. |
| `PROVIDER_FAILURE / provider_failure` | A delegated operation throws unexpectedly, returns the wrong type/width/shape, contradicts its contract or cannot establish its promised outcome. |

`MALFORMED_INPUT` excludes path/account/index errors, which consistently use
`PATH_BOUNDS`. Source/definition construction remaps data failures to its
documented construction reason, preserving provider/environment failures.
Research strings such as `malformed_key`, `unsupported_policy` and
`invalid_witness` are observations, not an existing public ABI to preserve.

There are separate lifecycle gates. Invalid configuration cannot produce a
wired operation/source. Dependency availability is checked at assembly and
again at a required facility's use when necessary; construction can therefore
fail before any request exists. Within a successfully constructed operation:

1. Validate the network value/admitted definition, then path (or account,
   then index), policy type/allowlist, and generic key text type/resource bound.
   No codec/ECC call occurs at this stage. The proposed absolute 255-element
   path guard precedes per-element iteration; it is separate from depth.
2. Receiving selects the exact account mapping, then calls generic derivation
   with `[0, index]`; it adds no branch choice, retry or account-key search.
3. Delegate checked decode; require exactly 78 bytes and valid common metadata.
   A root must have zero parent fingerprint and zero historical child number.
4. Check full public-version eligibility before compressed-point interpretation.
5. For a recognized version, validate point shape and delegated finite curve
   validity; then check explicit network/policy compatibility.
6. Check remaining depth; derive each requested component once, maintaining the
   complete node and emitting no partial result on failure.
7. Use the terminal policy composition and delegated encoder; return the full
   semantic result only after success.

<details>
<summary>View detailed ordered admission and exact-path derivation</summary>

![Ordered request and key admission, exact CKDpub attempts and a complete derived node; any failure aborts](diagrams/admission-and-exact-derivation.png)

</details>

The diagram exposes the ordered responsibilities; a box is not an approved
new capability/interface. HASH160 for the immediate-parent fingerprint is
separate from any final derived-key hash used by address construction.

First failing stage wins. Inside request shape, the order above settles the
otherwise unspecified simultaneous-fault case. Unknown version plus a bad point
remains `UNSUPPORTED_VERSION`; a recognized-version bad point plus incompatible
intent remains `MALFORMED_INPUT`; incompatible intent precedes insufficient
remaining depth. None of these permits remapping a provider malfunction to
malformed input without evidence of the provider's invalid-input signal.

All adapters translate their conventions at the owned boundary. The public
entry point must not indiscriminately catch all internal exceptions and erase
known semantic reasons. Conversely, a vendor exception with a familiar PHP
class or message is not sufficient to treat an arbitrary fault as bad input.
Retain the pinned invalid-signal and same-library classification limitations
from M03/M04; the API cannot promise to distinguish observationally identical
signals. A plausible wrong address remains a qualification trust limit.

`SensitiveParameter` applies to input-bearing public/helper calls that can
appear in library-owned exception traces, including provisioning rows and
serialized keys. Test with `zend.exception_ignore_args=0`; do not rely on a
deployment default. Public exception message, reason and previous chain must
not expose keys, chain codes, full wallet paths or raw vendor text. No library
logging, automatic input dumping or public mutable diagnostic context is added.
PHP's [redaction wrapper](https://www.php.net/manual/en/class.sensitiveparametervalue.php)
still retains an introspectable value: standard trace
redaction is not erasure. The semantic exception fields and normal rendered
diagnostics have the containment contract; this proposal does not claim that
PHP exception internals contain no recoverable input.
This does not promise to scrub arbitrary consumer stack frames, logging or
debuggers; the library must contain the data in its own diagnostic surface.

## Reusable lower capabilities

The concrete production adapter code remains M06 work. Proposed semantic
boundaries below constrain that implementation and its replacement tests;
they are not vendor APIs copied into the domain. Raw external ingress retains
original types; strict typed calls inside the admitted composition use the
documented byte/int values.

| Boundary | Return and failure meaning |
|---|---|
| `PublicPointOperations::admit(mixed $compressed): string` | Return identical 33-byte compressed encoding only after finite curve validation. Invalid input is malformed input; unexpected parse/serialization failure is provider failure. No point/GMP object escapes. |
| `PublicPointOperations::addScalar(mixed $compressed, mixed $tweak): ?string` | Validate the raw compressed key through the same admission contract and require exactly 32 big-endian bytes in `0..n-1`. Return a validated compressed result or distinguish provider-confirmed infinity. The sketch uses `null` for infinity. C3 owns that representation choice. Zero is identity. Invalid arguments fail; no modular reduction or vendor `false` as infinity. |
| `ExtendedPublicKeyAdmission::admit(mixed $text, mixed $network, mixed $policy): ExtendedPublicNode` | Apply the ordered checked-decode/structure/version/point/intent stages. Return an immutable complete node: four version bytes, integer depth, four fingerprint bytes, integer historical child number, 32 chain-code bytes and 33 admitted point bytes. Historical hardened child numbers are allowed. |
| `CkdPublicDerivation::derive(ExtendedPublicNode $parent, mixed $relativePath): ExtendedPublicNode` | Return the complete final node for the exact path. Throw owned `INVALID_CHILD` for an invalid edge or another documented failure; do not expose a partially successful node. No advancing variant or nullable child result. |
| PHP hashes/HMAC and `Hash160` composition | Binary outputs of 32/20/64 bytes for SHA-256/RIPEMD-160/HMAC-SHA512; HASH160 is SHA-256 then RIPEMD-160. HMAC key and message have distinct positions. Missing facility is environment failure; unexpected result is provider failure. No silent hex conversion. |
| `Base58Check::decode(mixed $text): string` / `encode(mixed $payload): string` | For this slice, decode admits 1–160 text bytes and returns nonempty checksum-free bytes including all version bytes; encode admits 1–78 binary payload bytes and returns complete checked text. Empty input/payload is malformed input, never a failure sentinel. The selected library owns checksum/alphabet machinery; extended-key structure remains in admission. |
| `SegwitV0KeyHashEncoder::encode(mixed $hrp, mixed $program): string` | Admit the selected lowercase HRP and exactly 20 binary bytes; return lowercase v0 Bech32 text. No decoder call in generation and no public SegWit decoding contract in this slice. |

For point/codec direct composition, input shape failures are owned exceptions;
provider outputs violating the same shape are provider failures, not caller
errors. Internal provider interfaces may use typed parameters because callers
have already established their raw types. Public façades must not rely on
weak PHP scalar coercion to establish byte/index admission.

CKDpub owns message layout, HMAC split, scalar-range admission, no-advance
behavior and metadata. A zero left half still changes chain code/depth/child
number/fingerprint. Parent fingerprint uses the immediate parent's HASH160.
An invalid left half does not become a reusable tweak value. Confirmed infinity causes immediate `INVALID_CHILD` regardless of the C3 outcome representation;
no public address method returns it. Fixed-width conversions use PHP facilities.

P2PKH and P2SH-P2WPKH reuse key HASH160, diverging at their actual payload
semantics: direct key hash versus HASH160 of `0014` plus that hash. P2WPKH
passes the original key hash as v0 witness program. Byte construction expresses
those owned semantics; it does not introduce a script engine, cryptographic
algorithm or standardized codec implementation.

## Contract review and downstream acceptance

The [language probe](php-boundary-probe.php), its
[strict callee](php-boundary-callee.php) and
[four-runtime results](php-boundary-results.json) reproduce weak-caller
coercion, caller-reference mutation through a readonly array, scalar-leaf
detachment, and `SensitiveParameter` rendering versus introspection on
PHP 8.2–8.5. They establish language behavior only. M05 must review the concrete choices
against the accepted semantics, resolve feasibility questions and assign their
acceptance cases before freezing. The production tests below execute when M06
or M07 exposes the corresponding capability; requiring an assembled receiving
API before M05 would invert the approved milestone order.

Reproduce with the images
from the [M05 record](README.md#executed-evidence-and-limits), repository mounted
read-only at `/repo`, no network, and:

```sh
php -d error_reporting=E_ALL -d display_errors=stderr \
  -d zend.exception_ignore_args=0 \
  /repo/docs/pips/PIP-0003/M05/php-boundary-probe.php
```

- Execute raw ingress from strict and weak PHP callers: numeric strings,
  booleans, floats, sparse paths, count bounds, integer extrema and unchanged
  copies. The proposed global 255-entry guard and within-shape failure order
  need named mixed-invalid cases; earlier probes do not establish them.
- Test pair-list definitions and source provisioning with duplicates before
  normalization, reordered equivalent data, aliased caller arrays, unknown
  fields, mismatched profiles and bypass attempts. The proposal's eager source
  lifecycle is new contract work, not something M04 has already implemented.
- Verify owned exception class/reason/message/chain behavior through both entry
  points and source construction, including faults during setup and use and
  library-owned trace arguments. No favorable public containment claim follows
  from research `category()` output.
- At M06, challenge declaration admission with cycles, unknown capabilities,
  duplicate bindings, missing ports and same-width semantic substitutions.
  Reject reordered admission, incorrect parameter roles and failure-path
  overrides before execution. Confirm that equivalent mainnet/testnet variants of each initial policy reuse its parameterized declaration.
- At M06/M07, inject a failure at each executable stage and record calls:
  no later stage, unselected policy, alternate provider or replacement result
  may occur. Preserve the original owned reason and diagnostic containment;
  confirm infinity aborts derivation while zero tweak completes correctly.
  Cover receiving source-selection failure before generic execution and
  generic failures without address/result construction in the receiving flow.
- Preserve normative complete-node/address anchors and two real adapter
  replacement exercises. Test valid-looking wrong outputs against independent
  expected values rather than requiring generation to decode its own output.
- Compare receiving/direct generic success and failure for multiple accounts,
  policies and network contexts, including missing mapping, insufficient depth,
  invalid first/final edge and changed provider conditions after provisioning.
  Tests must verify exactly one tuple and `[0, index]`, with no fallback.

C1 established independent policy flows and compatible resource reuse. Issue #45
records the [approved C2 authoring and ownership guarantees](#independent-review-and-follow-up).
The [preliminary schema and execution proposal](#preliminary-schema-and-execution-proposal)
identifies the remaining C3–C6 and public PHP choices. Production schema
validation and execution still require implementation and qualification.

Before M05 freeze, reconcile provider/runtime selection, signatures, data and
failure representations, feasibility evidence and assigned acceptance cases.
M06 applies those cases to the first complete branch. M07 adds the remaining
policies and receiving. M08/M09 own assembled verification and independent
challenge. No applicable CP is closed by this proposal alone.
