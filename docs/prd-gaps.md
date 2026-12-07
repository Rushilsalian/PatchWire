# PRD gaps already built into the prompts

Resolve or confirm these as you go; the prompts make agents raise them rather than guess.

1. **No egress versus installing dependencies.** The PRD wants no network during verification, but repos need `npm install`. Phase 0 (ADR-004) forces a two-step design.
2. **Detection under 1 hour versus a 60-minute default poll.** Worst-case latency is above the goal, so Phase 2 sets the MVP poll interval to 30 minutes.
3. **Sample RLS policy lacks `WITH CHECK` and covers only tables with `org_id`.** Phase 1 requires an RLS matrix and write checks for every table.
4. **"Pre-approved additions" is a short list.** Express, nodemailer, a JWT library, and a diff library all need an ADR; Phase 0 batches them into one.
5. **OpenAPI diff location.** Edge Functions run on Deno with limits; ADR-005 decides where the differ lives.
6. **Slack alerts** appear in the Team plan but not in the requirements. Phase 6 scaffolds them behind a flag and asks you.
7. **Two open questions** (MVP vendor, worker host) gate Phase 1 and Phase 3 respectively.
