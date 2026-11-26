-- Gate guard accounts: PIN hash, device bind, lockout, shift audit helper

create type public.gate_guard_status as enum ('active', 'revoked');

create table public.gate_guards (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  user_id uuid not null references public.users (id) on delete cascade,
  display_name text not null,
  login_email text not null unique,
  pin_hash text not null,
  status public.gate_guard_status not null default 'active',
  device_fingerprint text,
  fail_count int not null default 0,
  locked_until timestamptz,
  last_shift_name text,
  created_by uuid references public.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint gate_guards_name_len check (char_length(trim(display_name)) between 1 and 80),
  unique (tenant_id, user_id)
);

create index gate_guards_tenant_status_idx on public.gate_guards (tenant_id, status);

create trigger gate_guards_updated_at
before update on public.gate_guards
for each row execute function public.set_updated_at();

alter table public.gate_guards enable row level security;

create policy gate_guards_select on public.gate_guards
  for select to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
    or user_id = auth.uid()
  );

grant select on public.gate_guards to authenticated;

-- Attach an already-created auth user as a gate guard (called after admin createUser)
create or replace function public.create_gate_guard_v1(
  p_tenant_id uuid,
  p_user_id uuid,
  p_display_name text,
  p_login_email text,
  p_pin text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  digits text;
  guard_id uuid;
  membership_id uuid;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  digits := trim(coalesce(p_pin, ''));
  if digits !~ '^[0-9]{6,8}$' then
    raise exception 'PIN must be 6 to 8 digits' using errcode = '22023';
  end if;

  if nullif(trim(p_display_name), '') is null then
    raise exception 'display name is required' using errcode = '22023';
  end if;

  insert into public.users (id, name)
  values (p_user_id, trim(p_display_name))
  on conflict (id) do update
  set name = coalesce(public.users.name, excluded.name);

  select id into membership_id
  from public.memberships
  where user_id = p_user_id
    and tenant_id = p_tenant_id
    and flat_id is null
  limit 1;

  if membership_id is null then
    insert into public.memberships (user_id, tenant_id, status)
    values (p_user_id, p_tenant_id, 'active')
    returning id into membership_id;
  else
    update public.memberships
    set status = 'active'
    where id = membership_id;
  end if;

  insert into public.membership_roles (membership_id, role)
  values (membership_id, 'security')
  on conflict do nothing;

  insert into public.gate_guards (
    tenant_id, user_id, display_name, login_email, pin_hash, created_by
  )
  values (
    p_tenant_id, p_user_id, trim(p_display_name), lower(trim(p_login_email)),
    crypt(digits, gen_salt('bf')), uid
  )
  returning id into guard_id;

  update public.users
  set pin_hash = crypt(digits, gen_salt('bf'))
  where id = p_user_id;

  update public.tenants
  set settings = jsonb_set(
    coalesce(settings, '{}'::jsonb),
    array['checklist', 'guard_added'],
    'true'::jsonb,
    true
  )
  where id = p_tenant_id;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'create_gate_guard', guard_id::text);

  return jsonb_build_object(
    'id', guard_id,
    'user_id', p_user_id,
    'display_name', trim(p_display_name),
    'login_email', lower(trim(p_login_email)),
    'status', 'active'
  );
end;
$$;

revoke all on function public.create_gate_guard_v1(uuid, uuid, text, text, text) from public;
grant execute on function public.create_gate_guard_v1(uuid, uuid, text, text, text) to authenticated;

create or replace function public.list_gate_guards_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  return coalesce(
    (
      select jsonb_agg(
        jsonb_build_object(
          'id', g.id,
          'display_name', g.display_name,
          'status', g.status,
          'device_bound', g.device_fingerprint is not null,
          'locked_until', g.locked_until,
          'last_shift_name', g.last_shift_name,
          'created_at', g.created_at
        )
        order by g.created_at desc
      )
      from public.gate_guards g
      where g.tenant_id = p_tenant_id
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_gate_guards_v1(uuid) from public;
grant execute on function public.list_gate_guards_v1(uuid) to authenticated;

create or replace function public.reset_gate_guard_pin_v1(
  p_tenant_id uuid,
  p_guard_id uuid,
  p_pin text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  digits text;
  g public.gate_guards;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  digits := trim(coalesce(p_pin, ''));
  if digits !~ '^[0-9]{6,8}$' then
    raise exception 'PIN must be 6 to 8 digits' using errcode = '22023';
  end if;

  select * into g from public.gate_guards
  where id = p_guard_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'guard not found' using errcode = 'P0002';
  end if;

  update public.gate_guards
  set pin_hash = crypt(digits, gen_salt('bf')),
      fail_count = 0,
      locked_until = null,
      device_fingerprint = null
  where id = g.id;

  update public.users
  set pin_hash = crypt(digits, gen_salt('bf'))
  where id = g.user_id;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'reset_gate_guard_pin', g.id::text);

  return jsonb_build_object('id', g.id, 'ok', true, 'device_cleared', true);
end;
$$;

revoke all on function public.reset_gate_guard_pin_v1(uuid, uuid, text) from public;
grant execute on function public.reset_gate_guard_pin_v1(uuid, uuid, text) to authenticated;

create or replace function public.revoke_gate_guard_v1(
  p_tenant_id uuid,
  p_guard_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  g public.gate_guards;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into g from public.gate_guards
  where id = p_guard_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'guard not found' using errcode = 'P0002';
  end if;

  update public.gate_guards
  set status = 'revoked',
      device_fingerprint = null
  where id = g.id;

  update public.memberships
  set status = 'suspended'
  where user_id = g.user_id and tenant_id = p_tenant_id;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'revoke_gate_guard', g.id::text);

  return jsonb_build_object('id', g.id, 'status', 'revoked');
end;
$$;

revoke all on function public.revoke_gate_guard_v1(uuid, uuid) from public;
grant execute on function public.revoke_gate_guard_v1(uuid, uuid) to authenticated;

-- Called by server action before auth.signIn: validates PIN, lockout, device bind.
-- Returns login_email on success so the client/server can establish a session.
create or replace function public.begin_gate_pin_login_v1(
  p_tenant_slug text,
  p_pin text,
  p_device_fingerprint text,
  p_shift_guard_name text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  t public.tenants;
  g public.gate_guards;
  digits text;
  shift_name text := nullif(trim(coalesce(p_shift_guard_name, '')), '');
  device text := nullif(trim(coalesce(p_device_fingerprint, '')), '');
begin
  digits := trim(coalesce(p_pin, ''));
  if digits !~ '^[0-9]{6,8}$' then
    raise exception 'PIN must be 6 to 8 digits' using errcode = '22023';
  end if;

  if device is null then
    raise exception 'device fingerprint required' using errcode = '22023';
  end if;

  select * into t from public.tenants
  where lower(slug) = lower(trim(p_tenant_slug))
    and state not in ('deleted', 'pending_deletion');

  if not found then
    raise exception 'society not found' using errcode = 'P0002';
  end if;

  -- Find matching active guard by PIN (small N per society)
  select * into g
  from public.gate_guards gg
  where gg.tenant_id = t.id
    and gg.status = 'active'
    and gg.pin_hash = crypt(digits, gg.pin_hash)
  limit 1
  for update;

  if not found then
    -- Increment fail counts on all active guards for this tenant (shared pad abuse)
    update public.gate_guards
    set fail_count = fail_count + 1,
        locked_until = case
          when fail_count + 1 >= 5 then now() + interval '15 minutes'
          else locked_until
        end
    where tenant_id = t.id and status = 'active';

    raise exception 'invalid PIN' using errcode = '42501';
  end if;

  if g.locked_until is not null and g.locked_until > now() then
    raise exception 'gate account locked. Try again later' using errcode = 'P0001';
  end if;

  if g.device_fingerprint is not null and g.device_fingerprint <> device then
    raise exception 'this PIN is bound to another device. Ask admin to reset' using errcode = '42501';
  end if;

  update public.gate_guards
  set fail_count = 0,
      locked_until = null,
      device_fingerprint = coalesce(device_fingerprint, device),
      last_shift_name = coalesce(shift_name, last_shift_name)
  where id = g.id;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (
    t.id,
    g.user_id,
    'gate_pin_login',
    coalesce(shift_name, g.display_name)
  );

  return jsonb_build_object(
    'tenant_id', t.id,
    'tenant_slug', t.slug,
    'guard_id', g.id,
    'user_id', g.user_id,
    'login_email', g.login_email,
    'display_name', g.display_name,
    'shift_guard_name', coalesce(shift_name, g.display_name)
  );
end;
$$;

-- Callable by anon for gate pad login (rate-limited via fail_count/lockout)
revoke all on function public.begin_gate_pin_login_v1(text, text, text, text) from public;
grant execute on function public.begin_gate_pin_login_v1(text, text, text, text) to anon, authenticated;
