-- Platform console: tenant directory + lifecycle (manual, no payment gateway)

-- First user wins when the table is empty (staging bootstrap)
create or replace function public.claim_platform_owner_v1()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  existing int;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  select count(*)::int into existing from public.platform_users;
  if existing > 0 then
    if public.is_platform_admin() then
      return jsonb_build_object('ok', true, 'already', true, 'role',
        (select role from public.platform_users where user_id = uid));
    end if;
    raise exception 'platform owner already claimed' using errcode = '42501';
  end if;

  insert into public.users (id)
  values (uid)
  on conflict (id) do nothing;

  insert into public.platform_users (user_id, role)
  values (uid, 'owner');

  insert into public.platform_audit (actor_id, action, reason)
  values (uid, 'claim_platform_owner', 'bootstrap');

  return jsonb_build_object('ok', true, 'role', 'owner');
end;
$$;

revoke all on function public.claim_platform_owner_v1() from public;
grant execute on function public.claim_platform_owner_v1() to authenticated;

create or replace function public.list_platform_tenants_v1(
  p_query text default null,
  p_state public.tenant_state default null,
  p_limit int default 50
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  q text := nullif(trim(lower(coalesce(p_query, ''))), '');
  lim int := greatest(1, least(coalesce(p_limit, 50), 100));
begin
  if not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  return coalesce(
    (
      select jsonb_agg(to_jsonb(x) order by x.created_at desc)
      from (
        select
          t.id,
          t.name,
          t.slug,
          t.state,
          t.plan_id,
          p.key as plan_key,
          p.name as plan_name,
          t.trial_ends_at,
          t.created_at,
          (select count(*)::int from public.flats f where f.tenant_id = t.id) as flat_count,
          (select count(*)::int from public.memberships m
            where m.tenant_id = t.id and m.status = 'active') as member_count
        from public.tenants t
        left join public.plans p on p.id = t.plan_id
        where (p_state is null or t.state = p_state)
          and (
            q is null
            or lower(t.name) like '%' || q || '%'
            or lower(t.slug) like '%' || q || '%'
          )
        order by t.created_at desc
        limit lim
      ) x
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_platform_tenants_v1(text, public.tenant_state, int) from public;
grant execute on function public.list_platform_tenants_v1(text, public.tenant_state, int) to authenticated;

create or replace function public.get_platform_tenant_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  t public.tenants;
begin
  if not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into t from public.tenants where id = p_tenant_id;
  if not found then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  return jsonb_build_object(
    'id', t.id,
    'name', t.name,
    'slug', t.slug,
    'state', t.state,
    'plan_id', t.plan_id,
    'plan_key', (select key from public.plans where id = t.plan_id),
    'plan_name', (select name from public.plans where id = t.plan_id),
    'trial_ends_at', t.trial_ends_at,
    'settings', t.settings,
    'created_at', t.created_at,
    'flat_count', (select count(*)::int from public.flats f where f.tenant_id = t.id),
    'member_count', (select count(*)::int from public.memberships m
      where m.tenant_id = t.id and m.status = 'active'),
    'entitlements', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'key', e.key,
            'value', e.value,
            'source', e.source,
            'expires_at', e.expires_at
          )
          order by e.key
        )
        from public.tenant_entitlements e
        where e.tenant_id = t.id
      ),
      '[]'::jsonb
    )
  );
end;
$$;

revoke all on function public.get_platform_tenant_v1(uuid) from public;
grant execute on function public.get_platform_tenant_v1(uuid) to authenticated;

-- Lifecycle: extend_trial | suspend | reinstate | activate | start_deletion
create or replace function public.set_tenant_lifecycle_v1(
  p_tenant_id uuid,
  p_action text,
  p_reason text,
  p_trial_days int default 30
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  t public.tenants;
  action text := lower(trim(p_action));
  reason text := nullif(trim(coalesce(p_reason, '')), '');
  days int := greatest(1, least(coalesce(p_trial_days, 30), 365));
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if reason is null or char_length(reason) < 5 then
    raise exception 'reason is required (min 5 characters)' using errcode = '22023';
  end if;

  select * into t from public.tenants where id = p_tenant_id for update;
  if not found then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  if action = 'extend_trial' then
    update public.tenants
    set state = 'trial',
        trial_ends_at = greatest(coalesce(trial_ends_at, now()), now()) + make_interval(days => days)
    where id = t.id
    returning * into t;

  elsif action = 'suspend' then
    update public.tenants
    set state = 'suspended'
    where id = t.id
    returning * into t;

  elsif action = 'reinstate' then
    update public.tenants
    set state = case
      when trial_ends_at is not null and trial_ends_at > now() then 'trial'::public.tenant_state
      else 'active'::public.tenant_state
    end
    where id = t.id
    returning * into t;

  elsif action = 'activate' then
    update public.tenants
    set state = 'active'
    where id = t.id
    returning * into t;

  elsif action = 'start_deletion' then
    update public.tenants
    set state = 'pending_deletion'
    where id = t.id
    returning * into t;

  else
    raise exception 'unknown action' using errcode = '22023';
  end if;

  insert into public.platform_audit (actor_id, tenant_id, action, reason)
  values (uid, t.id, 'lifecycle:' || action, reason);

  return jsonb_build_object(
    'id', t.id,
    'state', t.state,
    'trial_ends_at', t.trial_ends_at,
    'action', action
  );
end;
$$;

revoke all on function public.set_tenant_lifecycle_v1(uuid, text, text, int) from public;
grant execute on function public.set_tenant_lifecycle_v1(uuid, text, text, int) to authenticated;

create or replace function public.set_tenant_entitlement_v1(
  p_tenant_id uuid,
  p_key text,
  p_value jsonb default 'true'::jsonb,
  p_reason text default null,
  p_expires_at timestamptz default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  reason text := nullif(trim(coalesce(p_reason, '')), '');
  k text := nullif(trim(p_key), '');
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if k is null then
    raise exception 'key is required' using errcode = '22023';
  end if;

  if reason is null or char_length(reason) < 5 then
    raise exception 'reason is required (min 5 characters)' using errcode = '22023';
  end if;

  if not exists (select 1 from public.tenants where id = p_tenant_id) then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  insert into public.tenant_entitlements (tenant_id, key, value, source, expires_at)
  values (p_tenant_id, k, coalesce(p_value, 'true'::jsonb), 'platform_override', p_expires_at)
  on conflict (tenant_id, key) do update
  set value = excluded.value,
      source = 'platform_override',
      expires_at = excluded.expires_at;

  insert into public.platform_audit (actor_id, tenant_id, action, reason)
  values (uid, p_tenant_id, 'entitlement:' || k, reason);

  return jsonb_build_object('tenant_id', p_tenant_id, 'key', k, 'value', coalesce(p_value, 'true'::jsonb));
end;
$$;

revoke all on function public.set_tenant_entitlement_v1(uuid, text, jsonb, text, timestamptz) from public;
grant execute on function public.set_tenant_entitlement_v1(uuid, text, jsonb, text, timestamptz) to authenticated;

create or replace function public.list_platform_audit_v1(
  p_tenant_id uuid default null,
  p_limit int default 50
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  lim int := greatest(1, least(coalesce(p_limit, 50), 100));
begin
  if not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  return coalesce(
    (
      select jsonb_agg(
        jsonb_build_object(
          'id', a.id,
          'actor_id', a.actor_id,
          'tenant_id', a.tenant_id,
          'action', a.action,
          'reason', a.reason,
          'at', a.at
        )
        order by a.at desc
      )
      from (
        select *
        from public.platform_audit
        where p_tenant_id is null or tenant_id = p_tenant_id
        order by at desc
        limit lim
      ) a
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_platform_audit_v1(uuid, int) from public;
grant execute on function public.list_platform_audit_v1(uuid, int) to authenticated;

-- Analysts are aggregates-only; owner/support/billing can mutate via is_platform_admin today.
-- Keep is_platform_admin as "any platform_users row" for MVP access to the console.
