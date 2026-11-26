-- Phase 2: visitors + gate RPCs (pass, approve/deny, check-in/out, walk-in)

create extension if not exists "pgcrypto";

create type public.visitor_status as enum (
  'scheduled',  -- pre-approved pass, expecting
  'pending',    -- walk-in waiting for resident
  'approved',   -- walk-in approved (or pass ready)
  'denied',
  'inside',
  'left',
  'cancelled',
  'expired'
);

create table public.visitors (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  flat_id uuid not null references public.flats (id) on delete cascade,
  name text not null,
  phone text,
  purpose text,
  status public.visitor_status not null default 'scheduled',
  pass_code_hash text,
  pass_expires_at timestamptz,
  expected_at timestamptz,
  approved_by uuid references public.users (id) on delete set null,
  created_by uuid references public.users (id) on delete set null,
  checked_in_at timestamptz,
  checked_out_at timestamptz,
  checked_in_by uuid references public.users (id) on delete set null,
  deny_reason text,
  idempotency_key text,
  version int not null default 1,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint visitors_name_len check (char_length(trim(name)) between 1 and 80),
  constraint visitors_phone_len check (phone is null or char_length(phone) <= 20)
);

create unique index visitors_tenant_idempotency_uidx
  on public.visitors (tenant_id, idempotency_key)
  where idempotency_key is not null;

create index visitors_tenant_status_idx on public.visitors (tenant_id, status);
create index visitors_tenant_flat_idx on public.visitors (tenant_id, flat_id);
create index visitors_tenant_expected_idx on public.visitors (tenant_id, expected_at);
create index visitors_pass_hash_idx on public.visitors (tenant_id, pass_code_hash)
  where pass_code_hash is not null;

create trigger visitors_updated_at
before update on public.visitors
for each row execute function public.set_updated_at();

-- Flat membership helper (active membership on this flat, or admin)
create or replace function public.can_act_on_flat(p_tenant_id uuid, p_flat_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(p_tenant_id))
    or exists (
      select 1
      from public.memberships m
      where m.tenant_id = p_tenant_id
        and m.user_id = auth.uid()
        and m.flat_id = p_flat_id
        and m.status = 'active'
    );
$$;

revoke all on function public.can_act_on_flat(uuid, uuid) from public;
grant execute on function public.can_act_on_flat(uuid, uuid) to authenticated;

alter table public.visitors enable row level security;

-- Residents: own flat. Gate/admin: tenant-wide via can_use.
create policy visitors_select on public.visitors
  for select to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'gate', 'view')
    or (
      public.can_use(tenant_id, 'visitors', 'view')
      and public.can_act_on_flat(tenant_id, flat_id)
    )
  );

create policy visitors_insert on public.visitors
  for insert to authenticated
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'visitors', 'manage')
    or public.can_use(tenant_id, 'gate', 'manage')
  );

create policy visitors_update on public.visitors
  for update to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'visitors', 'manage')
    or public.can_use(tenant_id, 'gate', 'manage')
  )
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'visitors', 'manage')
    or public.can_use(tenant_id, 'gate', 'manage')
  );

grant select, insert, update on public.visitors to authenticated;

create or replace function public._visitor_pass_code()
returns text
language sql
volatile
set search_path = public, extensions
as $$
  select upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8));
$$;

create or replace function public._hash_pass(p_code text)
returns text
language sql
immutable
set search_path = public, extensions
as $$
  select encode(digest(upper(trim(p_code)), 'sha256'), 'hex');
$$;

create or replace function public._visitor_row(v public.visitors, p_include_code text default null)
returns jsonb
language sql
stable
set search_path = public
as $$
  select jsonb_build_object(
    'id', v.id,
    'tenant_id', v.tenant_id,
    'flat_id', v.flat_id,
    'flat_number', (select f.number from public.flats f where f.id = v.flat_id),
    'name', v.name,
    'phone', v.phone,
    'purpose', v.purpose,
    'status', v.status,
    'expected_at', v.expected_at,
    'pass_expires_at', v.pass_expires_at,
    'approved_by', v.approved_by,
    'created_by', v.created_by,
    'checked_in_at', v.checked_in_at,
    'checked_out_at', v.checked_out_at,
    'version', v.version,
    'created_at', v.created_at,
    'pass_code', p_include_code
  );
$$;

-- ---------------------------------------------------------------------------
-- Create a pre-approved visitor pass (resident / admin)
-- ---------------------------------------------------------------------------

create or replace function public.create_visitor_pass_v1(
  p_tenant_id uuid,
  p_flat_id uuid,
  p_name text,
  p_phone text default null,
  p_purpose text default null,
  p_expected_at timestamptz default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  v public.visitors;
  code text;
  v_hash text;
  expected timestamptz;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'visitors', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if not public.can_act_on_flat(p_tenant_id, p_flat_id) then
    raise exception 'not allowed for this flat' using errcode = '42501';
  end if;

  if not exists (
    select 1 from public.flats f where f.id = p_flat_id and f.tenant_id = p_tenant_id
  ) then
    raise exception 'flat not found' using errcode = 'P0002';
  end if;

  if nullif(trim(p_name), '') is null then
    raise exception 'name is required' using errcode = '22023';
  end if;

  expected := coalesce(p_expected_at, now());
  code := public._visitor_pass_code();
  v_hash := public._hash_pass(code);

  insert into public.visitors (
    tenant_id, flat_id, name, phone, purpose, status,
    pass_code_hash, pass_expires_at, expected_at, approved_by, created_by
  )
  values (
    p_tenant_id, p_flat_id, trim(p_name), nullif(trim(coalesce(p_phone, '')), ''),
    nullif(trim(coalesce(p_purpose, '')), ''), 'scheduled',
    v_hash, expected + interval '24 hours', expected, uid, uid
  )
  returning * into v;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'create_visitor_pass', v.id::text);

  return public._visitor_row(v, code);
end;
$$;

revoke all on function public.create_visitor_pass_v1(uuid, uuid, text, text, text, timestamptz) from public;
grant execute on function public.create_visitor_pass_v1(uuid, uuid, text, text, text, timestamptz) to authenticated;

-- Regenerate pass (old code becomes invalid)
create or replace function public.regenerate_visitor_pass_v1(
  p_tenant_id uuid,
  p_visitor_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  v public.visitors;
  code text;
  v_hash text;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  select * into v from public.visitors
  where id = p_visitor_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'visitor not found' using errcode = 'P0002';
  end if;

  if not public.can_use(p_tenant_id, 'visitors', 'manage')
     or not public.can_act_on_flat(p_tenant_id, v.flat_id) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if v.status not in ('scheduled', 'approved') then
    raise exception 'pass cannot be regenerated in this state' using errcode = '22023';
  end if;

  code := public._visitor_pass_code();
  v_hash := public._hash_pass(code);

  update public.visitors
  set pass_code_hash = v_hash,
      pass_expires_at = coalesce(expected_at, now()) + interval '24 hours',
      version = version + 1
  where id = v.id
  returning * into v;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'regenerate_visitor_pass', v.id::text);

  return public._visitor_row(v, code);
end;
$$;

revoke all on function public.regenerate_visitor_pass_v1(uuid, uuid) from public;
grant execute on function public.regenerate_visitor_pass_v1(uuid, uuid) to authenticated;

-- List visitors for a resident flat (or all flats for admin)
create or replace function public.list_visitors_v1(
  p_tenant_id uuid,
  p_flat_id uuid default null,
  p_statuses public.visitor_status[] default null,
  p_limit int default 50
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  lim int := greatest(1, least(coalesce(p_limit, 50), 100));
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'visitors', 'view')
     and not public.can_use(p_tenant_id, 'gate', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_flat_id is not null and not public.can_act_on_flat(p_tenant_id, p_flat_id)
     and not public.can_use(p_tenant_id, 'gate', 'view') then
    raise exception 'not allowed for this flat' using errcode = '42501';
  end if;

  return coalesce(
    (
      select jsonb_agg(public._visitor_row(v) order by v.created_at desc)
      from (
        select vis.*
        from public.visitors vis
        where vis.tenant_id = p_tenant_id
          and (p_flat_id is null or vis.flat_id = p_flat_id)
          and (
            p_flat_id is not null
            or public.can_use(p_tenant_id, 'gate', 'view')
            or 'admin' = any (public.member_roles(p_tenant_id))
            or vis.flat_id in (
              select m.flat_id from public.memberships m
              where m.tenant_id = p_tenant_id
                and m.user_id = uid
                and m.status = 'active'
                and m.flat_id is not null
            )
          )
          and (p_statuses is null or vis.status = any (p_statuses))
        order by vis.created_at desc
        limit lim
      ) v
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_visitors_v1(uuid, uuid, public.visitor_status[], int) from public;
grant execute on function public.list_visitors_v1(uuid, uuid, public.visitor_status[], int) to authenticated;

-- Cancel a scheduled/approved/pending visitor
create or replace function public.cancel_visitor_v1(
  p_tenant_id uuid,
  p_visitor_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  v public.visitors;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  select * into v from public.visitors
  where id = p_visitor_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'visitor not found' using errcode = 'P0002';
  end if;

  if not public.can_use(p_tenant_id, 'visitors', 'manage')
     or not public.can_act_on_flat(p_tenant_id, v.flat_id) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if v.status not in ('scheduled', 'approved', 'pending') then
    raise exception 'visitor cannot be cancelled in this state' using errcode = '22023';
  end if;

  update public.visitors
  set status = 'cancelled',
      pass_code_hash = null,
      version = version + 1
  where id = v.id
  returning * into v;

  return public._visitor_row(v);
end;
$$;

revoke all on function public.cancel_visitor_v1(uuid, uuid) from public;
grant execute on function public.cancel_visitor_v1(uuid, uuid) to authenticated;

-- Approve / deny walk-in
create or replace function public.decide_visitor_v1(
  p_tenant_id uuid,
  p_visitor_id uuid,
  p_decision text, -- approve | deny
  p_deny_reason text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  v public.visitors;
  code text;
  v_hash text;
  decision text := lower(trim(p_decision));
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  select * into v from public.visitors
  where id = p_visitor_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'visitor not found' using errcode = 'P0002';
  end if;

  if not public.can_use(p_tenant_id, 'visitors', 'manage')
     or not public.can_act_on_flat(p_tenant_id, v.flat_id) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if v.status <> 'pending' then
    raise exception 'visitor is not waiting for approval' using errcode = '22023';
  end if;

  if decision = 'approve' then
    code := public._visitor_pass_code();
    v_hash := public._hash_pass(code);
    update public.visitors
    set status = 'approved',
        approved_by = uid,
        pass_code_hash = v_hash,
        pass_expires_at = now() + interval '4 hours',
        version = version + 1
    where id = v.id
    returning * into v;
    insert into public.audit_log (tenant_id, actor_id, action, target)
    values (p_tenant_id, uid, 'approve_visitor', v.id::text);
    return public._visitor_row(v, code);
  elsif decision = 'deny' then
    update public.visitors
    set status = 'denied',
        approved_by = uid,
        deny_reason = nullif(trim(coalesce(p_deny_reason, '')), ''),
        pass_code_hash = null,
        version = version + 1
    where id = v.id
    returning * into v;
    insert into public.audit_log (tenant_id, actor_id, action, target)
    values (p_tenant_id, uid, 'deny_visitor', v.id::text);
    return public._visitor_row(v);
  else
    raise exception 'decision must be approve or deny' using errcode = '22023';
  end if;
end;
$$;

revoke all on function public.decide_visitor_v1(uuid, uuid, text, text) from public;
grant execute on function public.decide_visitor_v1(uuid, uuid, text, text) to authenticated;

-- Gate lists by tab: expecting | waiting | inside
create or replace function public.gate_list_visitors_v1(
  p_tenant_id uuid,
  p_tab text default 'expecting'
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  tab text := lower(trim(p_tab));
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'gate', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  return coalesce(
    (
      select jsonb_agg(public._visitor_row(v) order by coalesce(v.expected_at, v.created_at))
      from public.visitors v
      where v.tenant_id = p_tenant_id
        and (
          (tab = 'expecting' and v.status in ('scheduled', 'approved'))
          or (tab = 'waiting' and v.status = 'pending')
          or (tab = 'inside' and v.status = 'inside')
        )
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.gate_list_visitors_v1(uuid, text) from public;
grant execute on function public.gate_list_visitors_v1(uuid, text) to authenticated;

-- Walk-in at the gate (creates pending approval)
create or replace function public.gate_walk_in_v1(
  p_tenant_id uuid,
  p_flat_id uuid,
  p_name text,
  p_phone text default null,
  p_purpose text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  v public.visitors;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'gate', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if not exists (
    select 1 from public.flats f where f.id = p_flat_id and f.tenant_id = p_tenant_id
  ) then
    raise exception 'flat not found' using errcode = 'P0002';
  end if;

  if nullif(trim(p_name), '') is null then
    raise exception 'name is required' using errcode = '22023';
  end if;

  insert into public.visitors (
    tenant_id, flat_id, name, phone, purpose, status, created_by, expected_at
  )
  values (
    p_tenant_id, p_flat_id, trim(p_name),
    nullif(trim(coalesce(p_phone, '')), ''),
    nullif(trim(coalesce(p_purpose, '')), ''),
    'pending', uid, now()
  )
  returning * into v;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'gate_walk_in', v.id::text);

  return public._visitor_row(v);
end;
$$;

revoke all on function public.gate_walk_in_v1(uuid, uuid, text, text, text) from public;
grant execute on function public.gate_walk_in_v1(uuid, uuid, text, text, text) to authenticated;

-- Check in by pass code (or visitor id). Idempotent via p_idempotency_key.
create or replace function public.gate_check_in_v1(
  p_tenant_id uuid,
  p_pass_code text default null,
  p_visitor_id uuid default null,
  p_idempotency_key text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  v public.visitors;
  v_hash text;
  key text := nullif(trim(coalesce(p_idempotency_key, '')), '');
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'gate', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if key is not null then
    select * into v from public.visitors
    where tenant_id = p_tenant_id and idempotency_key = key;
    if found then
      return public._visitor_row(v);
    end if;
  end if;

  if p_visitor_id is not null then
    select * into v from public.visitors
    where id = p_visitor_id and tenant_id = p_tenant_id
    for update;
  elsif nullif(trim(coalesce(p_pass_code, '')), '') is not null then
    v_hash := public._hash_pass(p_pass_code);
    select * into v from public.visitors
    where tenant_id = p_tenant_id
      and pass_code_hash = v_hash
      and status in ('scheduled', 'approved')
    order by created_at desc
    limit 1
    for update;
  else
    raise exception 'pass code or visitor id required' using errcode = '22023';
  end if;

  if not found then
    raise exception 'pass not found' using errcode = 'P0002';
  end if;

  if v.status = 'inside' then
    return public._visitor_row(v); -- already in
  end if;

  if v.status not in ('scheduled', 'approved') then
    raise exception 'visitor cannot check in in this state' using errcode = '22023';
  end if;

  if v.pass_expires_at is not null and v.pass_expires_at < now() then
    update public.visitors
    set status = 'expired', version = version + 1
    where id = v.id;
    raise exception 'pass expired' using errcode = '22023';
  end if;

  update public.visitors
  set status = 'inside',
      checked_in_at = now(),
      checked_in_by = uid,
      pass_code_hash = null, -- single-use
      idempotency_key = coalesce(key, idempotency_key),
      version = version + 1
  where id = v.id
  returning * into v;

  -- Checklist update inline: gate staff are not admins, so skip update_checklist_v1.
  update public.tenants
  set settings = jsonb_set(
    coalesce(settings, '{}'::jsonb),
    array['checklist', 'first_visitor'],
    'true'::jsonb,
    true
  )
  where id = p_tenant_id;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'gate_check_in', v.id::text);

  return public._visitor_row(v);
end;
$$;

revoke all on function public.gate_check_in_v1(uuid, text, uuid, text) from public;
grant execute on function public.gate_check_in_v1(uuid, text, uuid, text) to authenticated;

create or replace function public.gate_check_out_v1(
  p_tenant_id uuid,
  p_visitor_id uuid,
  p_idempotency_key text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  v public.visitors;
  key text := nullif(trim(coalesce(p_idempotency_key, '')), '');
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'gate', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into v from public.visitors
  where id = p_visitor_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'visitor not found' using errcode = 'P0002';
  end if;

  if v.status = 'left' then
    return public._visitor_row(v);
  end if;

  if v.status <> 'inside' then
    raise exception 'visitor is not inside' using errcode = '22023';
  end if;

  update public.visitors
  set status = 'left',
      checked_out_at = now(),
      idempotency_key = coalesce(key, idempotency_key),
      version = version + 1
  where id = v.id
  returning * into v;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'gate_check_out', v.id::text);

  return public._visitor_row(v);
end;
$$;

revoke all on function public.gate_check_out_v1(uuid, uuid, text) from public;
grant execute on function public.gate_check_out_v1(uuid, uuid, text) to authenticated;
