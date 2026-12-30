# PayCrypto.Me Primitives PHP — A Visual Showcase

> **Who this is for:** curious readers who want to understand what this project offers and proposes — no cryptography or protocol background needed.
>
> **What this page is:** a plain-language, diagram-led tour of the project's purpose, the promise of its first proposal ([PIP-0003](pips/PIP-0003/PIP-0003.md)), and a growing catalog of definitions, compositions, and flows as they are integrated.
>
> **What this page is not:** the technical manual or the source of truth. If this page and an owning record disagree, the owning record wins; this page is explanatory and non-normative.
>
> **Status snapshot:** 30 December 2026. The public interface is frozen, and the first working version is in review (not yet merged). For exact live status, see the [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state).

---

## The big picture in one minute

**One sentence:** PayCrypto.Me Primitives PHP turns **public** wallet information into **public receiving addresses** (the payment addresses you share to get paid), in a small, explicit, checkable way — without ever needing private keys.

**The mailbox analogy.** Think of a wallet as a post office that can create a very large number of mailbox addresses from one master secret. The master key stays in the wallet. To print new mailbox labels, you only need a **public branch of the wallet directory** — called an *extended public key* — plus a note saying which shelf and slot you want.

Primitives is a careful **address-label printer**:

1. You give it the public branch, an exact slot, a network (real or test), and an address style.
2. It checks that all four agree with each other.
3. It returns a **complete address** or a **clear, safe failure** — never a guessed or half-finished one.

![A wallet owner shares only a public extended key with any receiving product; the product asks Primitives for an address from explicit public inputs, and the payer sends funds to that address](diagrams/non-technical/01-public-address-without-keys.svg)

### If you remember only five things

| # | Idea | Why it matters |
|---|---|---|
| 1 | **Public only** | It works with public extended keys and public derivation. It never asks for a seed, private key, mnemonic, signing, or transaction. |
| 2 | **One explicit job** | Given a public extended key, an exact relative path, a network, and an address style, it returns a receiving address or a clear failure. |
| 3 | **No hidden behavior** | Same inputs give the same result. It does not keep state, pick address indexes, or silently try again. |
| 4 | **Data and behavior grow separately** | Network parameters live in validated data; reusable behavior is shared and new pieces appear only when something genuinely new is needed. |
| 5 | **Built to be checked** | Published examples, fixed test cases, boundary inputs, and planned independent verification let outside readers challenge the claims. |

---

## What the project offers

![Four explicit inputs — public extended key, exact relative path, network definition and address policy — enter one stateless call, which returns a complete result or a defined failure and never handles private keys, seeds, signing or transactions](diagrams/non-technical/02-request-and-outcome.svg)

### The offer at a glance

| | |
|---|---|
| **Job** | Derive a public receiving address from public information |
| **Inputs** | Extended public key · exact relative path · network definition · address policy |
| **Success** | A complete result: address, network, policy, and exact path |
| **Failure** | One defined, safe failure: no partial address, no leak of sensitive inputs, no silent fallback |
| **State** | Stateless: no memory between calls, no hidden address allocation |
| **Private material** | Never needed or handled: seed, mnemonic, private key, signing, transactions |
| **Approved initial reach** | Bitcoin `mainnet` and `testnet`, with three address styles (`p2pkh`, `p2sh-p2wpkh`, `p2wpkh`) as the target |

### The four inputs in everyday language

| Input | What it means | What to know |
|---|---|---|
| **Public extended key** | A public branch of a hierarchical wallet, written as a long text key such as `xpub…`, `ypub…`, `zpub…` on mainnet or `tpub…`, `upub…`, `vpub…` on testnet | It cannot spend funds, but it can reveal addresses and balances — treat it as private for privacy. |
| **Exact relative path** | The branch and slot you want below that key, for example `[0, 0]` | It must be a non-empty list within the key's remaining depth. You choose it; the library never advances to another slot on its own. |
| **Network definition** | The named network profile whose parameters apply | Today the shipped profiles are `mainnet` and `testnet`. Network and style are declared explicitly, never guessed from the key's appearance. |
| **Address policy** | The address style you want | The initial approved set is `p2pkh`, `p2sh-p2wpkh`, and `p2wpkh`. |

### For the code-curious

The frozen public API reads a public call like this:

```php
$result = DerivePublicAddress::default()->derive(
    $xpub,
    [0, 0],
    NetworkDefinitions::shipped()->get('mainnet'),
    AddressPolicy::P2PKH,
);

echo $result->address;
```

With the public example key used in the test vectors, path `[0, 0]` on `mainnet` yields `1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA`. A successful call returns the address plus the network, policy, and exact relative path it used. Anything wrong ends in one defined failure instead of a partial result.

---

## What PIP-0003 proposes

A **PIP** (PayCrypto.Me Improvement Proposal) is the record of **what** changes, **why**, and its **boundaries**. [PIP-0003](pips/PIP-0003/PIP-0003.md) is the proposal behind this first capability: **public address derivation**.

Its promise is deliberately modest and strict:

| Promise | In plain words |
|---|---|
| **Explicit inputs** | The caller declares the network and address style. They are never inferred from a prefix or default. |
| **Matching key** | The extended public key must belong to the declared network and address style. |
| **Exact path** | The library follows only the relative path you pass and tries each requested step once. If the protocol says the step cannot produce a valid child, it fails — it does not silently try the next number. |
| **Complete outcome** | You get the full result or a defined failure. There is no partial address and no second error channel. |
| **Safe failures** | Failures never echo sensitive inputs, paths, or third-party library internals. |
| **Public-only and local** | No private keys, seeds, signing, or transactions. Basic use does not depend on a mandatory cloud service. |

![A request passes through three caller-facing stages: check the request and its agreement, follow only the requested path once, then build the address for the chosen style; any problem returns a defined failure](diagrams/non-technical/04-request-journey.svg)

**Approved target vs. current delivery.** The approved target covers six combinations: `mainnet` and `testnet` × `p2pkh`, `p2sh-p2wpkh`, and `p2wpkh`. The first working version, now in review, covers `p2pkh` on both networks and explicitly rejects the other styles until they land. The showcase catalog below tracks what is actually integrated.

---

## What stays outside the library

One of the most useful parts of the offer is what it **does not** try to own:

![Responsibilities split across the wallet, the app or site using Primitives, and Primitives itself: the wallet exports only a public xpub and keeps private keys, the app chooses paths and tracks payment state, and Primitives derives and formats the requested public address](diagrams/non-technical/03-who-does-what.svg)

| Who | Keeps or decides |
|---|---|
| **Wallet / custody** | Seed, private keys, signing, and exporting the public extended key |
| **App or site using Primitives** (the *calling application*) | Which wallet or account maps to which extended public key, which relative path to ask for (for example `[0, index]`), requests, displayed addresses, and payment status |
| **Primitives** | Checking the request and its agreement, deriving exactly the public path you asked for, formatting the requested address, and returning a complete result or a clear failure |

Primitives is therefore **not** a wallet, a key manager, a transaction builder or signer, a blockchain node, a payment processor, an address allocator, or a catalog of every coin. It is one reusable public-information building block. Address allocation, order or invoice state, and payment detection stay in the software that uses it.

### Why the path is explicit: the PIP00061 story

An earlier proposal, [PIP00010](pips/PIP00010/PIP00010.md), imagined adding a merchant/account catalog and a fixed receiving branch `[0, index]` inside Primitives. Later analysis showed those belong to the payment application, not to a stateless public helper: mapping accounts to wallet keys is an application decision, and keeping such a catalog inside this library added complexity without making the address result any stronger.

[PIP00061](pips/PIP00061/PIP00061.md) superseded PIP00010. Primitives kept **one stateless operation** with an explicit relative path, while the app or site using it owns account mapping and chooses paths. The old proposal stays in history; the simpler boundary is the current one.

---

## The showcase catalog

This is the part of the page designed to grow. Every public-facing **definition**, **composition**, and **flow** — whether in review or integrated — gets an entry here with a plain description and its snapshot status.

- **Definition** — validated data describing a network or format the library needs (for example, which key prefixes and address parameters belong to a network). New definitions appear here as they are admitted.
- **Composition** — a reusable piece of behavior assembled from smaller pieces and shared by one or more flows.
- **Flow** — one complete end-to-end task with clear inputs and outcomes.

### Definitions

| Definition | What it describes | Snapshot status |
|---|---|---|
| **`mainnet`** | Bitcoin's real network profile: `p2pkh` (`1…`), `p2sh-p2wpkh` (`3…`), `p2wpkh` (`bc1…`), and allowed public key prefixes `xpub` / `ypub` / `zpub` | Frozen in the public interface; `p2pkh` in review, other styles planned |
| **`testnet`** | Bitcoin's practice network profile: the same three styles with test-network prefixes (`tpub` / `upub` / `vpub`) and test address forms (`m…` / `n…`, `2…`, `tb1…`) | Frozen in the public interface; `p2pkh` in review, other styles planned |

No other networks are admitted yet.

### Compositions

| Composition | What it does for you | Snapshot status |
|---|---|---|
| **Request and key validation** | Rejects malformed public keys and keys that do not match the declared network and address style | In review with the first working version |
| **Exact public derivation** | Walks the requested relative path using public information only, one requested step at a time | In review with the first working version |
| **Address construction** | Turns the derived public key into the requested address style | `p2pkh` in review; wrapped and native SegWit planned |

### Flows

| Flow | Inputs → outcome | Snapshot status |
|---|---|---|
| **Derive public address** | Extended public key + exact relative path + network + address policy → complete result or defined failure | In review for `p2pkh` on `mainnet` and `testnet`; `p2sh-p2wpkh` and `p2wpkh` planned |

At this snapshot, that is the whole public-facing set: two network definitions, three compositions, and one flow. New entries appear here as work is added or integrated.

### Address styles at a glance

![Availability map for Bitcoin mainnet and testnet across the three address styles; p2pkh is in review now, while p2sh-p2wpkh and p2wpkh are planned next](diagrams/non-technical/05-address-styles-status.svg)

`p2pkh` produces the familiar legacy-style labels (`1…` on mainnet; `m…` or `n…` on testnet). `p2sh-p2wpkh` produces wrapped SegWit labels (`3…` on mainnet; `2…` on testnet). `p2wpkh` produces native SegWit labels (`bc1…` on mainnet; `tb1…` on testnet). They share the same explicit-input and exact-path rules; the final step builds each style's own address form.

---

## Where the project stands today

![Delivery path: scope and public interface settled, first working version in review, remaining address styles planned, and independent verification planned after delivery](diagrams/non-technical/06-delivery-path.svg)

- **Settled:** the proposal scope and one stateless, public-only operation; the public interface is frozen.
- **In review:** the first working version (`p2pkh` on `mainnet` and `testnet`), with tests and a standalone example.
- **Planned next:** `p2sh-p2wpkh` and `p2wpkh` on both networks, followed by independent verification of the whole capability.
- **Not yet ready:** no production release has been made. Passing tests and checks do not prove a release is defect-free; review supported behavior, test vectors, dependency versions, and release status before using it where real money is at stake.

Exact status, technical milestones, and next actions live in the [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state).

---

## Why you can check it

- **Independent anchors:** results are checked against published protocol examples, fixed project test cases, tricky boundary and malformed-input cases, and comparisons with other implementations. Disagreement is investigated, never settled by majority vote.
- **Borrowed expertise, contained:** heavy cryptographic math and standard encodings come from established libraries or runtime facilities. Their internal objects and errors do not leak into the public result.
- **No silent fallback:** if something required is missing or misbehaves, the call ends in a defined failure rather than a guess.
- **Honest limits:** the project is public-key-only, narrow in scope today, and still pre-release. A public extended key cannot spend funds, but it can reveal addresses and balances.

---

## How this page grows

When a new definition, composition, or flow is integrated, or an entry's status changes:

1. Add or update its row in the **showcase catalog** with a plain description and snapshot status.
2. Update the affected diagrams and their `.mmd` sources, then regenerate the SVG and PNG exports.
3. Bump the **status snapshot** date and keep the link to the [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state) as the live source of truth.

The owning records keep the detailed rules, contracts, evidence, and review history. This page stays a showcase: what the project offers, what it proposes next, and how a curious reader can explore it.

---

## Continue reading

| If you want to… | Start here |
|---|---|
| See the project's public overview | [Root README](../README.md) |
| Read the first capability proposal | [PIP-0003 — Public Address Derivation](pips/PIP-0003/PIP-0003.md) |
| Understand the simplified stateless boundary | [PIP00061](pips/PIP00061/PIP00061.md) and its superseded predecessor [PIP00010](pips/PIP00010/PIP00010.md) |
| Check exact current status and next steps | [PIP-0003 Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state) |
| Inspect the frozen public PHP interface | [Public PHP API Freeze](pips/PIP-0003/M05/PUBLIC-API-FREEZE.md) |
| Explore technical documentation, including internals | [Documentation Map](README.md) |

---

## Diagram files and provenance

Each diagram on this page has an editable Mermaid source beside its portable SVG and raster PNG:

| Diagram | Editable source | SVG | PNG |
|---|---|---|---|
| Addresses without keys | [01-public-address-without-keys.mmd](diagrams/non-technical/01-public-address-without-keys.mmd) | [SVG](diagrams/non-technical/01-public-address-without-keys.svg) | [PNG](diagrams/non-technical/01-public-address-without-keys.png) |
| The offer | [02-request-and-outcome.mmd](diagrams/non-technical/02-request-and-outcome.mmd) | [SVG](diagrams/non-technical/02-request-and-outcome.svg) | [PNG](diagrams/non-technical/02-request-and-outcome.png) |
| Who does what | [03-who-does-what.mmd](diagrams/non-technical/03-who-does-what.mmd) | [SVG](diagrams/non-technical/03-who-does-what.svg) | [PNG](diagrams/non-technical/03-who-does-what.png) |
| Request journey | [04-request-journey.mmd](diagrams/non-technical/04-request-journey.mmd) | [SVG](diagrams/non-technical/04-request-journey.svg) | [PNG](diagrams/non-technical/04-request-journey.png) |
| Address styles and status | [05-address-styles-status.mmd](diagrams/non-technical/05-address-styles-status.mmd) | [SVG](diagrams/non-technical/05-address-styles-status.svg) | [PNG](diagrams/non-technical/05-address-styles-status.png) |
| Delivery path | [06-delivery-path.mmd](diagrams/non-technical/06-delivery-path.mmd) | [SVG](diagrams/non-technical/06-delivery-path.svg) | [PNG](diagrams/non-technical/06-delivery-path.png) |

Rendered with the configured local Mermaid MCP server (`mcp-mermaid` 0.2.1, Mermaid 11.12.0, tool `generate_mermaid_diagram`, theme `default`, white background, output type `svg`, native SVG text via `htmlLabels: false`). Final SVGs and PNGs were produced with [`export_artifacts.py`](../tools/skills/diagram-artifacts/scripts/export_artifacts.py) at 1600 px width using librsvg `rsvg-convert` 2.63.4 and `pngquant` 3.0.3. Sources remain the authority for regeneration.
