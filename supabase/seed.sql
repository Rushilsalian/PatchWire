-- Patchwire Deterministic Development & Isolation-Test Seed Data
-- Idempotent (ON CONFLICT DO NOTHING) for safe repeated execution.

-- ---------------------------------------------------------------------------
-- Local-Dev-Only Runtime Role Credentials (SEC-P1-03)
-- Migration 004 sets runtime roles to NOLOGIN with PASSWORD NULL.
-- Do NOT execute seed.sql in staging or production; provision vault secrets instead.
-- ---------------------------------------------------------------------------
alter role noesis_app with login password 'noesis_app_dev';
alter role noesis_worker with login password 'noesis_worker_dev';

-- Orgs: Org A and Org B
insert into public.noesis_patchwire_orgs (id, name, slug, plan)
values
  ('11111111-1111-4111-8111-111111111111', 'Org A', 'org-a', 'team'),
  ('22222222-2222-4222-8222-222222222222', 'Org B', 'org-b', 'free')
on conflict do nothing;

-- Users: Alice (Org A) and Bob (Org B)
insert into public.noesis_patchwire_users (id, email, name, status)
values
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'alice@orga.test', 'Alice', 'active'),
  ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'bob@orgb.test', 'Bob', 'active')
on conflict do nothing;

-- Memberships: each user owns their respective org
insert into public.noesis_patchwire_memberships (org_id, user_id, role)
values
  ('11111111-1111-4111-8111-111111111111', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'owner'),
  ('22222222-2222-4222-8222-222222222222', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'owner')
on conflict do nothing;

-- Global MVP Vendor: Stripe (ADR-001)
insert into public.noesis_patchwire_vendors (
  id, slug, name, spec_url, changelog_url, spec_format, poll_interval_min
)
values (
  '33333333-3333-4333-8333-333333333333',
  'stripe',
  'Stripe',
  'https://raw.githubusercontent.com/stripe/openapi/master/latest/spec3.json',
  'https://stripe.com/docs/changelog',
  'openapi',
  30
)
on conflict do nothing;

-- GitHub App Installations for Org A and Org B
insert into public.noesis_patchwire_installations (
  id, org_id, github_installation_id, account_login, status
)
values
  (
    '44444444-4444-4444-8444-444444444441',
    '11111111-1111-4111-8111-111111111111',
    100001,
    'org-a-gh',
    'active'
  ),
  (
    '44444444-4444-4444-8444-444444444442',
    '22222222-2222-4222-8222-222222222222',
    100002,
    'org-b-gh',
    'active'
  )
on conflict do nothing;

-- Repositories for Org A and Org B
insert into public.noesis_patchwire_repos (
  id, org_id, installation_id, github_repo_id, full_name, default_branch, enabled
)
values
  (
    '55555555-5555-4555-8555-555555555551',
    '11111111-1111-4111-8111-111111111111',
    '44444444-4444-4444-8444-444444444441',
    200001,
    'org-a-gh/billing-service',
    'main',
    true
  ),
  (
    '55555555-5555-4555-8555-555555555552',
    '22222222-2222-4222-8222-222222222222',
    '44444444-4444-4444-8444-444444444442',
    200002,
    'org-b-gh/checkout-api',
    'main',
    true
  )
on conflict do nothing;

-- Repo-to-Vendor associations (scoped via repos.org_id)
insert into public.noesis_patchwire_repo_vendors (
  repo_id, vendor_id, detected_via, sdk_package
)
values
  (
    '55555555-5555-4555-8555-555555555551',
    '33333333-3333-4333-8333-333333333333',
    'sdk_import',
    'stripe'
  ),
  (
    '55555555-5555-4555-8555-555555555552',
    '33333333-3333-4333-8333-333333333333',
    'sdk_import',
    'stripe'
  )
on conflict do nothing;
