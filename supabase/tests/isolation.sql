-- Cross-tenant isolation checks.
-- Run after migrations + seed against a local Supabase DB.
-- Usage: psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f supabase/tests/isolation.sql

begin;

-- Synthetic auth users (bypass handle_new_user by inserting into public.users after)
create extension if not exists "pgcrypto";

-- Helper: create auth user if missing (local only)
do $$
declare
  u_a uuid := 'cccccccc-cccc-cccc-cccc-ccccccccccc1';
  u_b uuid := 'cccccccc-cccc-cccc-cccc-ccccccccccc2';
begin
  insert into auth.users (
    id, instance_id, aud, role, email, encrypted_password,
    email_confirmed_at, raw_app_meta_data, raw_user_meta_data,
    created_at, updated_at
  )
  values
    (
      u_a, '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated',
      'owner-a@example.com', crypt('password', gen_salt('bf')),
      now(), '{"provider":"email","providers":["email"]}'::jsonb,
      '{"full_name":"Owner A"}'::jsonb, now(), now()
    ),
    (
      u_b, '00000000-0000-0000-0000-000000000000', 'authenticated', 'authenticated',
      'owner-b@example.com', crypt('password', gen_salt('bf')),
      now(), '{"provider":"email","providers":["email"]}'::jsonb,
      '{"full_name":"Owner B"}'::jsonb, now(), now()
    )
  on conflict (id) do nothing;

  insert into public.users (id, name) values
    (u_a, 'Owner A'),
    (u_b, 'Owner B')
  on conflict (id) do nothing;

  insert into public.memberships (id, user_id, tenant_id, flat_id, status)
  values
    (
      'dddddddd-dddd-dddd-dddd-ddddddddddd1',
      u_a,
      'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1',
      'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaf1',
      'active'
    ),
    (
      'dddddddd-dddd-dddd-dddd-ddddddddddd2',
      u_b,
      'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2',
      'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbf1',
      'active'
    )
  on conflict do nothing;

  insert into public.membership_roles (membership_id, role) values
    ('dddddddd-dddd-dddd-dddd-ddddddddddd1', 'owner'),
    ('dddddddd-dddd-dddd-dddd-ddddddddddd1', 'admin'),
    ('dddddddd-dddd-dddd-dddd-ddddddddddd2', 'owner')
  on conflict do nothing;
end $$;

-- As Owner A: can see tenant A flats, not tenant B
set local role authenticated;
select set_config('request.jwt.claim.sub', 'cccccccc-cccc-cccc-cccc-ccccccccccc1', true);
select set_config('request.jwt.claim.role', 'authenticated', true);

do $$
declare
  n int;
begin
  select count(*) into n from public.flats where tenant_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  if n < 1 then
    raise exception 'FAIL: Owner A cannot see tenant A flats';
  end if;

  select count(*) into n from public.flats where tenant_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2';
  if n <> 0 then
    raise exception 'FAIL: Owner A can see tenant B flats (% rows)', n;
  end if;

  select count(*) into n from public.tenants where id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2';
  if n <> 0 then
    raise exception 'FAIL: Owner A can see tenant B row';
  end if;

  if public.can_use('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2', 'visitors', 'view') then
    raise exception 'FAIL: Owner A can_use visitors on tenant B';
  end if;

  if not public.can_use('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'visitors', 'view') then
    raise exception 'FAIL: Owner A cannot_use visitors on tenant A';
  end if;

  raise notice 'PASS: Owner A isolated from tenant B';
end $$;

-- As Owner B: cannot see tenant A
select set_config('request.jwt.claim.sub', 'cccccccc-cccc-cccc-cccc-ccccccccccc2', true);

do $$
declare
  n int;
begin
  select count(*) into n from public.flats where tenant_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  if n <> 0 then
    raise exception 'FAIL: Owner B can see tenant A flats (% rows)', n;
  end if;

  raise notice 'PASS: Owner B isolated from tenant A';
end $$;

reset role;
rollback;

select 'isolation tests completed (rolled back fixture writes where applicable)' as result;
