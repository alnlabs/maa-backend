-- Physical operational purge + preferred active society for multi-membership

alter table public.users
  add column if not exists active_tenant_id uuid references public.tenants (id) on delete set null;

create table if not exists public.deletion_certificates (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  tenant_slug text,
  tenant_name text,
  actor_id uuid references public.users (id) on delete set null,
  reason text not null,
  purged_at timestamptz not null default now(),
  summary jsonb not null default '{}'::jsonb
);

create index if not exists deletion_certificates_tenant_idx
  on public.deletion_certificates (tenant_id);

alter table public.deletion_certificates enable row level security;

create policy deletion_certificates_select on public.deletion_certificates
  for select to authenticated
  using (public.is_platform_admin());

grant select on public.deletion_certificates to authenticated;

create or replace function public.set_active_tenant_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if p_tenant_id is null then
    raise exception 'tenant is required' using errcode = '22023';
  end if;

  if not public.is_platform_admin() and not public.is_tenant_member(p_tenant_id) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  insert into public.users (id)
  values (uid)
  on conflict (id) do nothing;

  update public.users
  set active_tenant_id = p_tenant_id
  where id = uid;

  return jsonb_build_object('active_tenant_id', p_tenant_id);
end;
$$;

revoke all on function public.set_active_tenant_v1(uuid) from public;
grant execute on function public.set_active_tenant_v1(uuid) to authenticated;

-- Prefer saved active society when caller omits p_tenant_id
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
  if active_tenant is null and u_row.active_tenant_id is not null then
    if exists (
      select 1
      from jsonb_array_elements(memberships) x
      where (x ->> 'tenant_id')::uuid = u_row.active_tenant_id
    ) or public.is_platform_admin() then
      active_tenant := u_row.active_tenant_id;
    end if;
  end if;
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

-- Purge operational PII; keep ledger/flats for retention; mark tenant deleted
create or replace function public.purge_tenant_v1(
  p_tenant_id uuid,
  p_reason text,
  p_force boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  reason text := nullif(trim(coalesce(p_reason, '')), '');
  t public.tenants;
  until_at timestamptz;
  summary jsonb;
  n_visitors int := 0;
  n_requests int := 0;
  n_notices int := 0;
  n_invites int := 0;
  n_members int := 0;
  n_guards int := 0;
  cert_id uuid;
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

  if t.state = 'deleted' then
    raise exception 'tenant already purged' using errcode = '22023';
  end if;

  if t.state <> 'pending_deletion' and not coalesce(p_force, false) then
    raise exception 'tenant must be pending_deletion (or pass force)' using errcode = '22023';
  end if;

  until_at := nullif(t.settings #>> '{deletion,recoverable_until}', '')::timestamptz;
  if t.state = 'pending_deletion'
     and until_at is not null
     and until_at > now()
     and not coalesce(p_force, false) then
    raise exception 'recovery window still open — wait or force with reason' using errcode = '22023';
  end if;

  select count(*)::int into n_notices from public.notices where tenant_id = p_tenant_id;
  select count(*)::int into n_requests from public.requests where tenant_id = p_tenant_id;
  select count(*)::int into n_visitors from public.visitors where tenant_id = p_tenant_id;
  select count(*)::int into n_invites from public.invites where tenant_id = p_tenant_id;
  select count(*)::int into n_members from public.memberships where tenant_id = p_tenant_id;
  select count(*)::int into n_guards from public.gate_guards where tenant_id = p_tenant_id;

  delete from public.notice_reads where tenant_id = p_tenant_id;
  delete from public.notices where tenant_id = p_tenant_id;

  delete from public.request_messages
  where request_id in (select id from public.requests where tenant_id = p_tenant_id);
  delete from public.requests where tenant_id = p_tenant_id;

  delete from public.visitors where tenant_id = p_tenant_id;
  delete from public.invites where tenant_id = p_tenant_id;

  delete from public.notification_devices where tenant_id = p_tenant_id;
  delete from public.support_access_sessions where tenant_id = p_tenant_id;
  delete from public.label_history where tenant_id = p_tenant_id;
  delete from public.tenant_labels where tenant_id = p_tenant_id;
  delete from public.tenant_entitlements where tenant_id = p_tenant_id;

  delete from public.membership_roles
  where membership_id in (select id from public.memberships where tenant_id = p_tenant_id);
  delete from public.memberships where tenant_id = p_tenant_id;

  delete from public.gate_guards where tenant_id = p_tenant_id;

  summary := jsonb_build_object(
    'visitors_deleted', n_visitors,
    'requests_deleted', n_requests,
    'notices_cleared', n_notices,
    'invites_deleted', n_invites,
    'memberships_deleted', n_members,
    'guards_deleted', n_guards,
    'ledger_retained', true,
    'flats_retained', true,
    'forced', coalesce(p_force, false)
  );

  insert into public.deletion_certificates (tenant_id, tenant_slug, tenant_name, actor_id, reason, summary)
  values (t.id, t.slug, t.name, uid, reason, summary)
  returning id into cert_id;

  update public.tenants
  set state = 'deleted',
      name = 'Deleted society',
      settings = jsonb_build_object(
        'deletion', jsonb_build_object(
          'purged_at', now(),
          'certificate_id', cert_id,
          'reason', reason
        )
      )
  where id = t.id;

  update public.users
  set active_tenant_id = null
  where active_tenant_id = p_tenant_id;

  insert into public.platform_audit (actor_id, tenant_id, action, reason)
  values (uid, p_tenant_id, 'purge_tenant', reason);

  return jsonb_build_object(
    'ok', true,
    'certificate_id', cert_id,
    'summary', summary
  );
end;
$$;

revoke all on function public.purge_tenant_v1(uuid, text, boolean) from public;
grant execute on function public.purge_tenant_v1(uuid, text, boolean) to authenticated;
