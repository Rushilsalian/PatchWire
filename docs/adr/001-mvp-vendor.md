# ADR-001: MVP Target Vendor API

- **Status:** Accepted (2026-12-07 — Stripe approved as MVP vendor; both `stripe/openapi` and `stripe-node` are open-source under the MIT License and free to poll/test)
- **Date:** 2026-12-07
- **Owner:** Architect (Phase 0)

## Context & Need

`docs/PRD.md` defines Patchwire's initial wedge as going deep on **one** third-party vendor before expanding to additional APIs:

> "Start with one vendor where breaking releases are scheduled and public, and be measurably better there: merge rate without edits, time from spec change to PR. Depth on one vendor beats breadth across many."

To satisfy Phase 2 (M1: Spec Watcher and semantic diff validated against 3 historical spec versions) and Phase 3–4 (AST call-site scanning and verified TypeScript PR generation), the MVP vendor must provide:

1. A machine-readable, versioned OpenAPI 3.x specification in a public repository with accessible historical versions.
2. Public, linkable changelogs and migration notes (used in PR descriptions and `pgvector` doc chunks).
3. Predictable or well-documented breaking changes so historical spec diffs can be verified against manual review.
4. A widely adopted official TypeScript/Node.js SDK used across our ICP (TypeScript teams of 5–200 engineers running production APIs).

## Recommendation

**Recommend Candidate 1: Stripe** as the MVP vendor target, pending explicit human approval in `docs/open-questions.md`.

Verified Stripe artifacts:
- **Spec repository:** `https://github.com/stripe/openapi`
- **Machine-readable OpenAPI 3.0 specs:**
  - `https://raw.githubusercontent.com/stripe/openapi/master/latest/spec3.json`
  - `https://raw.githubusercontent.com/stripe/openapi/master/latest/spec3.sdk.json`
  - Legacy path `/openapi/spec3.json`
- **Changelog & release feed:** `https://stripe.com/docs/changelog` and `https://github.com/stripe/openapi/releases`
- **Release cadence:** Continuous OpenAPI spec artifact updates as API changes ship, paired with **twice-yearly scheduled breaking API releases since 2024** (matching the PRD wedge requirement directly).
- **Official TypeScript/Node SDK:** `stripe` on npm (ships first-party TypeScript types).

Why Stripe fits the PRD wedge:
- **Scheduled breaking releases:** Twice-yearly breaking versions give Patchwire clean, high-signal breaking change sets with clear migration docs, making M1 historical diff validation and design-partner onboarding straightforward.
- **High ICP overlap:** Nearly every TypeScript SaaS team in the 5–200 engineer ICP uses `stripe` in production, simplifying design-partner recruitment (5 repos target) and making a public Stripe breaking-change tracker an effective GTM asset.
- **Rich historical tags:** `stripe/openapi` maintains tagged releases so M1 ("Diff of 3 historical spec versions matches manual review") can run deterministically offline against real archived releases.

## Alternatives Considered

### Candidate 2: Twilio
- **Spec repository:** `https://github.com/twilio/twilio-oai` (OpenAPI specs organized per product under `spec/json/` and `spec/yaml/`).
- **Changelog & upgrade guides:** `https://github.com/twilio/twilio-oai/blob/main/CHANGES.md` and `UPGRADE.md`.
- **Release cadence:** Continuous automated Librarian releases across many product-specific OpenAPI files rather than a single consolidated spec on a fixed twice-yearly breaking release calendar.
- **Official Node SDK:** `twilio` on npm.

Why Twilio is the runner-up rather than primary MVP choice:
- **Multi-spec fragmentation:** Twilio splits specifications across many per-product files (`spec/json/*.json`), requiring multi-file spec polling, versioning, and per-product mapping from day one.
- **Unscheduled cadence:** Continuous automated releases mean breaking changes are not concentrated in predictable, well-publicized biannual releases, which weakens the public breaking-change tracker wedge compared to Stripe.

### Other Considered Vendors (Deferred post-MVP)
- **OpenAI / Anthropic / GitHub / Slack:** High ICP usage, but OpenAPI specs vary in completeness, stability, or breaking-release cadence compared to Stripe's dedicated `stripe/openapi` release history.

## Trade-offs

- **Spec size & complexity (Stripe):** Stripe's `spec3.json` is a large single-file OpenAPI 3.0 document (multi-megabyte JSON with thousands of schemas and `$ref` pointers). Parsing and diffing it puts real memory/CPU pressure on runtime environments, which directly motivates ADR-005 (moving OpenAPI diff execution from Edge Functions to the Node.js worker).
- **API-version pinning in Stripe:** Stripe accounts pin an API version (`apiVersion` option in `new Stripe(...)` or account dashboard default), so a breaking release affects teams upgrading their `apiVersion` or SDK major version rather than breaking unpinned calls overnight. Patchwire's scanner and PR generator will need to account for `apiVersion` and `stripe` SDK usage patterns in Phase 3–4.
- **Single-vendor focus:** Optimizing AST patterns for the `stripe` SDK first may delay multi-vendor generalization, though the PRD explicitly identifies depth on one vendor as the right early wedge.

## Cost of Leaving

Low-to-moderate if decoupled properly:
- `noesis_patchwire_vendors` and `noesis_patchwire_spec_snapshots` are already vendor-agnostic tables (`spec_url`, `changelog_url`, `spec_format`).
- Switching from Stripe to Twilio (or adding Twilio second) only requires seeding a new vendor row, implementing a multi-spec fetcher adapter if specs are split across files, and adding SDK call-site matching patterns in `apps/worker` (`ts-morph`) without altering core DB schema, tenancy, or queue architecture.

## Decision

**Stripe** is accepted as the MVP target vendor (`github.com/stripe/openapi` and `stripe` on npm are both open-source MIT-licensed and free to fetch/test without a paid account). See `docs/open-questions.md`.
