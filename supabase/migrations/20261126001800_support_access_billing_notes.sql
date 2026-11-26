-- Support access (time-limited, audited) + manual billing notes on tenants

create table if not exists public.support_access_sessions (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  actor_id uuid not null references public.users (id) on delete cascade,
  reason text not null,
  starts_at timestamptz not null default now(),
  ends_at timestamptz not null,
  ended_at timestamptz,
  constraint support_access_reason_len check (char_length(trim(reason)) >= 5),
  constraint support_access_window check (ends_at > starts_at)
);

create index if not exists support_access_tenant_active_idx
  on public.support_access_sessions (tenant_id, ends_at desc)
  where ended_at is null;

create index if not exists support_access_actor_idx
  on public.support_access_sessions (actor_id, ends_at desc);

alter table public.support_access_sessions enable row level security;

create policy support_access_select on public.support_access_sessions
  for select to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  );

grant select on public.support_access_sessions to authenticated;

create or replace function public.active_support_access(p_tenant_id uuid)
returns public.support_access_sessions
language sql
stable
security definer
set search_path = public
as $$
  select s.*
  from public.support_access_sessions s
  where s.tenant_id = p_tenant_id
    and s.ended_at is null
    and s.ends_at > now()
  order by s.starts_at desc
  limit 1;
$$;

revoke all on function public.active_support_access(uuid) from public;
grant execute on function public.active_support_access(uuid) to authenticated;

create or replace function public.start_support_access_v1(
  p_tenant_id uuid,
  p_reason text,
  p_minutes int default 30
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  reason text := nullif(trim(coalesce(p_reason, '')), '');
  mins int := greatest(5, least(coalesce(p_minutes, 30), 120));
  sess public.support_access_sessions;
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

  if not exists (select 1 from public.tenants where id = p_tenant_id) then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  -- Close any open sessions for this tenant first
  update public.support_access_sessions
  set ended_at = now()
  where tenant_id = p_tenant_id
    and ended_at is null
    and ends_at > now();

  insert into public.users (id) values (uid) on conflict (id) do nothing;

  insert into public.support_access_sessions (tenant_id, actor_id, reason, ends_at)
  values (p_tenant_id, uid, reason, now() + make_interval(mins => mins))
  returning * into sess;

  insert into public.platform_audit (actor_id, tenant_id, action, reason)
  values (uid, p_tenant_id, 'support_access_start', reason || ' (' || mins || 'm)');

  return jsonb_build_object(
    'id', sess.id,
    'tenant_id', sess.tenant_id,
    'actor_id', sess.actor_id,
    'reason', sess.reason,
    'starts_at', sess.starts_at,
    'ends_at', sess.ends_at
  );
end;
$$;

revoke all on function public.start_support_access_v1(uuid, text, int) from public;
grant execute on function public.start_support_access_v1(uuid, text, int) to authenticated;

create or replace function public.end_support_access_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  closed int := 0;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  update public.support_access_sessions
  set ended_at = now()
  where tenant_id = p_tenant_id
    and ended_at is null
    and ends_at > now();

  get diagnostics closed = row_count;

  if closed > 0 then
    insert into public.platform_audit (actor_id, tenant_id, action, reason)
    values (uid, p_tenant_id, 'support_access_end', 'ended early');
  end if;

  return jsonb_build_object('ok', true, 'closed', closed);
end;
$$;

revoke all on function public.end_support_access_v1(uuid) from public;
grant execute on function public.end_support_access_v1(uuid) to authenticated;

-- Manual invoice / billing note (no payment gateway)
create or replace function public.set_tenant_billing_note_v1(
  p_tenant_id uuid,
  p_invoice_ref text,
  p_amount_paise bigint default null,
  p_note text default null,
  p_paid_at timestamptz default null,
  p_next_due_at timestamptz default null,
  p_reason text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  reason text := nullif(trim(coalesce(p_reason, '')), '');
  invoice_ref text := nullif(trim(coalesce(p_invoice_ref, '')), '');
  note text := nullif(trim(coalesce(p_note, '')), '');
  billing jsonb;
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

  if not exists (select 1 from public.tenants where id = p_tenant_id) then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  billing := jsonb_build_object(
    'invoice_ref', invoice_ref,
    'amount_paise', p_amount_paise,
    'note', note,
    'paid_at', p_paid_at,
    'next_due_at', p_next_due_at,
    'updated_at', now(),
    'updated_by', uid
  );

  update public.tenants
  set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{billing}', billing, true)
  where id = p_tenant_id;

  insert into public.platform_audit (actor_id, tenant_id, action, reason)
  values (
    uid,
    p_tenant_id,
    'billing_note',
    reason || coalesce(' · ' || invoice_ref, '')
  );

  return billing;
end;
$$;

revoke all on function public.set_tenant_billing_note_v1(uuid, text, bigint, text, timestamptz, timestamptz, text) from public;
grant execute on function public.set_tenant_billing_note_v1(uuid, text, bigint, text, timestamptz, timestamptz, text) to authenticated;

-- Enrich platform tenant payload with support + billing
create or replace function public.get_platform_tenant_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  t public.tenants;
  sess public.support_access_sessions;
begin
  if not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into t from public.tenants where id = p_tenant_id;
  if not found then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  sess := public.active_support_access(p_tenant_id);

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
    'billing', t.settings -> 'billing',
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
    ),
    'support_access', case when sess.id is null then null else jsonb_build_object(
      'id', sess.id,
      'actor_id', sess.actor_id,
      'reason', sess.reason,
      'starts_at', sess.starts_at,
      'ends_at', sess.ends_at
    ) end
  );
end;
$$;

revoke all on function public.get_platform_tenant_v1(uuid) from public;
grant execute on function public.get_platform_tenant_v1(uuid) to authenticated;

-- Surface active support banner in society context
create or replace function public.get_my_context_v1(p_tenant_id uuid default null)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  active_tenant uuid;
  result jsonb;
  labels jsonb := '{}'::jsonb;
  features jsonb := '{}'::jsonb;
  permissions jsonb := '{}'::jsonb;
  memberships jsonb;
  u_row public.users%rowtype;
  t_row public.tenants%rowtype;
  min_app text := '1.0.0';
  labels_version int := 1;
  support jsonb := null;
  sess public.support_access_sessions;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  select * into u_row from public.users where id = uid;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'membership_id', m.id,
        'tenant_id', m.tenant_id,
        'tenant_name', tn.name,
        'tenant_slug', tn.slug,
        'tenant_state', tn.state,
        'flat_id', m.flat_id,
        'flat_number', f.number,
        'status', m.status,
        'roles', coalesce((
          select jsonb_agg(mr.role order by mr.role)
          from public.membership_roles mr
          where mr.membership_id = m.id
        ), '[]'::jsonb)
      )
      order by tn.name
    ),
    '[]'::jsonb
  )
  into memberships
  from public.memberships m
  join public.tenants tn on tn.id = m.tenant_id
  left join public.flats f on f.id = m.flat_id
  where m.user_id = uid
    and m.status = 'active'
    and tn.state <> 'deleted';

  active_tenant := p_tenant_id;
  if active_tenant is null then
    select (memberships -> 0 ->> 'tenant_id')::uuid into active_tenant;
  end if;

  if active_tenant is not null then
    if not public.is_platform_admin() and not public.is_tenant_member(active_tenant) then
      raise exception 'not a member of tenant' using errcode = '42501';
    end if;

    select * into t_row from public.tenants where id = active_tenant;
    labels_version := greatest(1, coalesce((t_row.settings ->> 'labels_version')::int, 1));

    select coalesce(jsonb_object_agg(tf.feature_key, tf.enabled), '{}'::jsonb)
    into features
    from public.tenant_features tf
    where tf.tenant_id = active_tenant;

    select coalesce(
      jsonb_object_agg(rp.feature_key, rp.level::text),
      '{}'::jsonb
    )
    into permissions
    from (
      select feature_key, max(level) as level
      from public.role_permissions
      where tenant_id = active_tenant
        and role = any (public.member_roles(active_tenant))
      group by feature_key
    ) rp;

    select coalesce(
      jsonb_object_agg(lk.key, coalesce(tl.text, lt.text, lk.default_text)),
      '{}'::jsonb
    )
    into labels
    from public.label_keys lk
    left join public.tenant_labels tl
      on tl.key = lk.key
     and tl.tenant_id = active_tenant
     and tl.lang = 'en'
     and tl.text is not null
    left join public.label_translations lt
      on lt.key = lk.key and lt.lang = 'en';

    sess := public.active_support_access(active_tenant);
    if sess.id is not null then
      support := jsonb_build_object(
        'id', sess.id,
        'actor_id', sess.actor_id,
        'reason', sess.reason,
        'starts_at', sess.starts_at,
        'ends_at', sess.ends_at
      );
    end if;
  end if;

  result := jsonb_build_object(
    'user', jsonb_build_object(
      'id', uid,
      'name', u_row.name,
      'avatar_url', u_row.avatar_url
    ),
    'memberships', memberships,
    'active_tenant_id', active_tenant,
    'tenant', case when t_row.id is null then null else jsonb_build_object(
      'id', t_row.id,
      'name', t_row.name,
      'slug', t_row.slug,
      'state', t_row.state,
      'plan_id', t_row.plan_id,
      'settings', t_row.settings
    ) end,
    'features', features,
    'permissions', permissions,
    'labels', labels,
    'labels_version', labels_version,
    'is_platform_admin', public.is_platform_admin(),
    'minimum_app_version', min_app,
    'support_access', support
  );

  return result;
end;
$$;

revoke all on function public.get_my_context_v1(uuid) from public;
grant execute on function public.get_my_context_v1(uuid) to authenticated;
