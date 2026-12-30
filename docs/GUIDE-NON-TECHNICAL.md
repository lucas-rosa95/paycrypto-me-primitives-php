# PayCrypto.Me Primitives PHP — A Visual Showcase

> **Who this is for:** curious readers who want to understand what this project offers and proposes — no cryptography or programming background needed.
>
> **What this page is:** a plain-language, diagram-led tour of the project's purpose, what it offers, and what its first proposal ([PIP-0003](pips/PIP-0003/PIP-0003.md)) sets out to do. It also keeps a growing catalog of public pieces as the project is built.
>
> **What this page is not:** the technical manual or the source of truth. If this page and an owning record disagree, the owning record wins; this page is explanatory and non-normative. Live availability, supported combinations, and next steps belong to the [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state).

---

## The project in one minute

**One sentence.** PayCrypto.Me Primitives PHP helps payment software turn a **public wallet key** into **receiving addresses** — the payment addresses a customer sends funds to — without ever touching the keys that can spend money.

**A familiar case: a payment link.** Imagine an online store that sends a payment link with every order. The store's wallet holds the spending keys and shares only a **public wallet key** with the checkout. For each order or invoice, the checkout needs one fresh receiving address. Instead of re-implementing wallet rules itself, it asks Primitives: *"Using this public wallet key, this chosen position, this network, and this address format, what is the address?"* Primitives returns a complete address — or a clear refusal if something does not fit.

![A merchant wallet shares only a public wallet key with a payment link or checkout; the checkout asks Primitives for an address from public information, and the customer pays the address shown on the payment link](diagrams/non-technical/01-payment-link-flow.svg)

The customer never sees this exchange; they simply pay the address shown on the payment link. The wallet never hands over spending power.

### If you remember only five things

| # | Idea | Why it matters |
|---|---|---|
| 1 | **Public only** | It works from public wallet keys. It never needs recovery words, private keys, or the ability to sign payments or move funds. |
| 2 | **One explicit job** | Given a public wallet key, one chosen position, a network, and an address format, it returns a receiving address or a clear refusal. |
| 3 | **No hidden behavior** | Same inputs give the same address. It remembers nothing between requests, does not pick the next position, and does not quietly try again. |
| 4 | **Built from reusable pieces** | Network details live in checked data; shared behavior is reused; new pieces are added only when something genuinely new is needed. |
| 5 | **Meant to be checked** | Published examples, fixed test cases, tricky boundary inputs, and independent checks let outside readers challenge the claims. |

---

## What the project offers

![Four explicit choices — public wallet key, chosen position, network, and address format — enter one request that stands alone; it returns a complete address or a clear refusal and never handles private keys, signing, or moving funds](diagrams/non-technical/02-request-and-outcome.svg)

### The offer at a glance

| | |
|---|---|
| **Job** | Build a public receiving address from public information |
| **Inputs** | Public wallet key · chosen position · network · address format |
| **Success** | A complete address, ready to show or share |
| **Refusal** | A clear failure with a brief reason: no partial address and no silent fallback |
| **Memory between requests** | None. Each request stands alone and leaves nothing behind |
| **Spending power** | Never needed or handled: no recovery words, private keys, signing payments, or moving funds |

### The four inputs in everyday language

| Input | What it means | What to know |
|---|---|---|
| **Public wallet key** | A text key shared by the wallet that can prepare receiving addresses | It cannot spend funds, but it can reveal addresses and balances — treat it as private for privacy. |
| **Chosen position** | Which slot in the wallet this request is for, such as "branch 0, slot 0" — chosen by the payment software for each order or invoice | It must be an exact, non-empty list within the key's available depth. The library follows only the position you pass; it never advances to another slot on its own. |
| **Network** | Whether the address is for the real Bitcoin network or the practice Bitcoin network | Declared explicitly, never guessed from how a key looks. |
| **Address format** | Which kind of Bitcoin address to produce: classic, wrapped, or newer | Declared explicitly, never inferred. |

For method names, exact types, and return shapes, see the [Public PHP interface reference](pips/PIP-0003/M05/PUBLIC-API-FREEZE.md). This page stays at the level of the offer.

---

## What the first proposal, PIP-0003, sets out to do

A **PIP** (PayCrypto.Me Improvement Proposal) records **what** changes, **why**, and its **boundaries**. [PIP-0003](pips/PIP-0003/PIP-0003.md) is the proposal behind this first capability: building public receiving addresses.

Its promise is deliberately modest and strict:

| Promise | In plain words |
|---|---|
| **Explicit choices** | The caller declares the network and address format. They are never guessed or assumed. |
| **Matching key** | The public wallet key must belong to the declared network and address format. |
| **Exact position** | The library follows only the position you pass and tries each requested step once. If a step cannot produce a valid next key, it stops with a refusal instead of silently trying the next number. |
| **Complete outcome** | You get the full result or a clear refusal. There is no partial address and no second error channel. |
| **Safe refusals** | Refusals never echo sensitive inputs, positions, or third-party library internals. |
| **Public-only and local** | No private keys, recovery words, signing, or transactions. Everyday use does not depend on a mandatory cloud service. |

![A request passes through three stages: check that network, format, key, and position agree; follow only the chosen position once; build the address in the chosen format. Any problem ends in a clear refusal](diagrams/non-technical/04-request-journey.svg)

**Scope of the proposal.** PIP-0003 covers Bitcoin's real and practice networks and the three address formats described below: classic, wrapped, and newer. It does not try to cover other coins or payment features.

---

## What stays outside the library

One of the most useful parts of the offer is what it **does not** try to own:

![Responsibilities split across the wallet, the payment software, and Primitives: the wallet shares only a public wallet key and keeps spending keys; the payment software chooses positions and tracks payment status; Primitives builds the requested address or returns a clear refusal](diagrams/non-technical/03-who-does-what.svg)

| Who | Keeps or decides |
|---|---|
| **Wallet or custody provider** | Holds the spending keys, approves and signs payments, and shares only a public wallet key |
| **Payment software** (store, checkout, app, or site) | Links each wallet to its public key, chooses the position for each order or invoice, decides which addresses to show, and tracks payment status |
| **PayCrypto.Me Primitives** | Checks that key, position, network, and format agree; follows only the chosen position; builds the requested address; and returns a complete address or a clear refusal |

Primitives is therefore **not** a wallet or key manager, a payment processor, an order or payment tracker, an address planner that picks the next slot, or a catalog of every coin. It is one reusable building block for public information. Address planning, orders, invoices, and payment detection stay in the software that uses it.

### Why the payment software chooses the position: the PIP00061 story

An earlier proposal, [PIP00010](pips/PIP00010/PIP00010.md), imagined keeping an account catalog and a fixed receiving position inside Primitives. Later analysis found those belong to the payment software: matching accounts to wallets, deciding which address belongs to which order, and remembering payment status are application decisions. Keeping such a catalog inside a library that remembers nothing added complexity without making the address result any stronger.

[PIP00061](pips/PIP00061/PIP00061.md) superseded PIP00010. Primitives kept **one standalone operation** with a chosen position, while the payment software keeps account mapping and chooses positions. The older proposal remains in history; the simpler boundary is the current one.

---

## The showcase catalog

This is the part of the page designed to grow. Every public-facing **definition**, **composition**, and **flow** gets a plain-language entry here. Exact rules and current availability stay in the owning records and the [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state).

- **Definition** — checked data the library needs, such as a network profile.
- **Composition** — reusable behavior assembled from smaller pieces and shared by one or more flows.
- **Flow** — one complete end-to-end job with clear inputs and outcomes.

### Definitions

| Definition | What it describes |
|---|---|
| **Real Bitcoin network** | The network profile for Bitcoin's real network: its three address formats and the public keys accepted for it |
| **Practice Bitcoin network** | The same profile for Bitcoin's practice network, with practice-network address forms and keys so nobody spends real funds by mistake |

These network profiles are the starting scope of [PIP-0003](pips/PIP-0003/PIP-0003.md). Other networks would need their own proposal and definition.

### Compositions

| Composition | What it does for you |
|---|---|
| **Checking the request** | Rejects malformed public keys and keys that do not match the declared network and address format |
| **Following the chosen position** | Walks the exact position asked for using public information only, one step at a time |
| **Building the address** | Turns the resulting public key into an address in the chosen format |

### Flows

| Flow | Inputs → outcome |
|---|---|
| **Build a public receiving address** | Public wallet key + chosen position + network + address format → complete address or clear refusal |

The proposal starts with two network definitions, three shared compositions, and one complete flow. New entries appear here as the project takes on new capabilities.

### The three address formats at a glance

![Three Bitcoin address formats on the real and practice networks: classic starts with 1… on the real network or m…/n… on practice; wrapped starts with 3… or 2…; newer starts with bc1… or tb1…](diagrams/non-technical/05-three-address-formats.svg)

| Format | Real network | Practice network | In plain words |
|---|---|---|---|
| **Classic** | starts with `1…` | starts with `m…` or `n…` | the oldest and most familiar form |
| **Wrapped** | starts with `3…` | starts with `2…` | a newer payment scheme wrapped inside an older-looking address |
| **Newer** | starts with `bc1…` | starts with `tb1…` | the newest native form, written in lowercase letters and digits |

All three follow the same rules: explicit inputs, exact position, and a complete address or a clear refusal. Only the final building step differs.

---

## Availability and honest limits

This page explains the offer; it is not a release announcement. The project is still under development, so what is available, which combinations are supported, and what comes next can change. For exact live status and next steps, see the [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state).

What stays true regardless of delivery stage:

- **Results can be checked:** results are tested against published protocol examples, fixed project test cases, tricky boundary and bad-input cases, and comparisons with other implementations. Disagreement is investigated, never settled by majority vote.
- **Borrowed expertise, kept inside:** heavy cryptographic math and standard encodings come from established libraries or runtime facilities. Their internal objects and errors never leak into the public result.
- **No silent fallback:** if something required is missing or misbehaves, the request ends in a clear refusal rather than a guess.
- **Narrow on purpose:** the project handles public information only. A public wallet key cannot spend funds, but it can reveal addresses and balances, so it still deserves careful handling.

Before using pre-release software with real money, check the latest review, tests, dependency versions, and release notes.

---

## How this page grows

When a new public definition, composition, or flow is proposed or added:

1. Add or update its plain-language row in the **showcase catalog**, linking the owning record for exact rules and status.
2. Update any affected diagram `.mmd` source, then regenerate its SVG and PNG exports.
3. Keep this page focused on what the project offers and proposes; leave availability and progress in the [Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state).

The owning records keep the detailed rules, contracts, evidence, and review history. This page stays a showcase: what the project offers, what it proposes, and how a curious reader can explore it.

---

## Continue reading

| If you want to… | Start here |
|---|---|
| See the project's public overview | [Root README](../README.md) |
| Read the first capability proposal | [PIP-0003 — Public Address Derivation](pips/PIP-0003/PIP-0003.md) |
| Understand the simpler standalone boundary | [PIP00061](pips/PIP00061/PIP00061.md) and its superseded predecessor [PIP00010](pips/PIP00010/PIP00010.md) |
| Check exact current status and next steps | [PIP-0003 Execution Plan](pips/PIP-0003/EXECUTION-PLAN.md#current-state) |
| Inspect method names, types, and return shapes | [Public PHP interface reference](pips/PIP-0003/M05/PUBLIC-API-FREEZE.md) |
| Explore technical documentation, including internals | [Documentation Map](README.md) |

---

## Diagram files and provenance

Each diagram on this page has an editable Mermaid source beside its portable SVG and raster PNG:

| Diagram | Editable source | SVG | PNG |
|---|---|---|---|
| Payment link flow | [01-payment-link-flow.mmd](diagrams/non-technical/01-payment-link-flow.mmd) | [SVG](diagrams/non-technical/01-payment-link-flow.svg) | [PNG](diagrams/non-technical/01-payment-link-flow.png) |
| The offer | [02-request-and-outcome.mmd](diagrams/non-technical/02-request-and-outcome.mmd) | [SVG](diagrams/non-technical/02-request-and-outcome.svg) | [PNG](diagrams/non-technical/02-request-and-outcome.png) |
| Who does what | [03-who-does-what.mmd](diagrams/non-technical/03-who-does-what.mmd) | [SVG](diagrams/non-technical/03-who-does-what.svg) | [PNG](diagrams/non-technical/03-who-does-what.png) |
| Request journey | [04-request-journey.mmd](diagrams/non-technical/04-request-journey.mmd) | [SVG](diagrams/non-technical/04-request-journey.svg) | [PNG](diagrams/non-technical/04-request-journey.png) |
| Three address formats | [05-three-address-formats.mmd](diagrams/non-technical/05-three-address-formats.mmd) | [SVG](diagrams/non-technical/05-three-address-formats.svg) | [PNG](diagrams/non-technical/05-three-address-formats.png) |

Rendered with the configured local Mermaid MCP server (`mcp-mermaid` 0.2.1, Mermaid 11.12.0, tool `generate_mermaid_diagram`, theme `default`, white background, output type `svg`, native SVG text via `htmlLabels: false`). Final SVGs and PNGs were produced with [`export_artifacts.py`](../tools/skills/diagram-artifacts/scripts/export_artifacts.py) at 1600 px width using librsvg `rsvg-convert` 2.63.4 and `pngquant` 3.0.3. Sources remain the authority for regeneration.
