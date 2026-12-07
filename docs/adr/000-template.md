# ADR-NNN: <Title>

- **Status:** Proposed | Accepted | Rejected | Superseded
- **Date:** YYYY-MM-DD
- **Authors:** <Role / Name>
- **Reviewers:** <Role / Name>

> Keep ADRs concise (target ~1 page) and grounded in [`docs/PRD.md`](../PRD.md) and [`GEMINI.md`](../../GEMINI.md). Any deviation from the locked stack or addition beyond the pre-approved dependencies requires an `Accepted` ADR before implementation begins.

## Context and Need

- What problem, requirement, or constraint in [`docs/PRD.md`](../PRD.md) triggers this decision?
- What technical boundaries, security/tenancy rules, or operational limits apply?

## Recommendation / Decision

- State the proposed recommendation (while `Proposed`) or final choice (once `Accepted`).
- List concrete implementation parameters (versions, URLs, packages, hosting tier, or boundaries) so reviewers can evaluate without ambiguity.

## Alternatives Considered

| Option | Summary | Pros | Cons |
| --- | --- | --- | --- |
| Option A (Recommended) | ... | ... | ... |
| Option B | ... | ... | ... |
| Option C | ... | ... | ... |

## Trade-offs

- What performance, cost, operational complexity, security, or developer-experience trade-offs does this choice introduce?
- How are the downsides mitigated?

## Cost of Leaving

- If Patchwire needs to reverse or migrate off this decision later, what must change (schema, worker boundaries, API contracts, vendor adapters, infra)?
- Estimate migration effort and identify any lock-in points or abstraction boundaries that keep exit cost low.

## Open Questions / Approval Checklist

- [ ] Does this comply with all non-negotiables in [`GEMINI.md`](../../GEMINI.md) (RLS/tenancy, no Supabase Auth, sandbox isolation, PR-only writes)?
- [ ] Are any unresolved questions logged in [`docs/open-questions.md`](../open-questions.md)?
- [ ] Human decision recorded and `Status` updated to `Accepted` or `Rejected` before dependent code is written.
