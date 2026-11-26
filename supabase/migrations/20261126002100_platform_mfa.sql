-- Platform console MFA (Supabase Auth TOTP → JWT aal=aal2)
-- Society-app paths keep using is_platform_admin() without AAL2.
-- Console RPCs must call require_platform_console().

create or replace function public.platform_aal()
returns text
language sql
stable
as $$
  select coalesce(auth.jwt() ->> 'aal', 'aal1');
$$;

revoke all on function public.platform_aal() from public;
grant execute on function public.platform_aal() to authenticated;

create or replace function public.require_platform_console()
returns void
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if public.platform_aal() <> 'aal2' then
    raise exception 'mfa required' using errcode = '42501';
  end if;
end;
$$;

revoke all on function public.require_platform_console() from public;
grant execute on function public.require_platform_console() to authenticated;

create or replace function public.platform_mfa_status_v1()
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  aal text := public.platform_aal();
  is_admin boolean := public.is_platform_admin();
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  return jsonb_build_object(
    'is_platform_admin', is_admin,
    'aal', aal,
    'mfa_ok', is_admin and aal = 'aal2'
  );
end;
$$;

revoke all on function public.platform_mfa_status_v1() from public;
grant execute on function public.platform_mfa_status_v1() to authenticated;

-- ---------------------------------------------------------------------------
-- Console RPCs: require AAL2 (full current bodies, MFA gate at top)
-- ---------------------------------------------------------------------------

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
  perform public.require_platform_console();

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
  perform public.require_platform_console();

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
  perform public.require_platform_console();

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
  perform public.require_platform_console();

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
  perform public.require_platform_console();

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
    end,
    settings = coalesce(settings, '{}'::jsonb) - 'deletion'
    where id = t.id
    returning * into t;

  elsif action = 'activate' then
    update public.tenants
    set state = 'active',
        settings = coalesce(settings, '{}'::jsonb) - 'deletion'
    where id = t.id
    returning * into t;

  elsif action = 'start_deletion' then
    update public.tenants
    set state = 'pending_deletion',
        settings = jsonb_set(
          coalesce(settings, '{}'::jsonb),
          '{deletion}',
          jsonb_build_object(
            'requested_at', now(),
            'requested_by', uid,
            'reason', reason,
            'recoverable_until', now() + interval '30 days'
          ),
          true
        )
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
  perform public.require_platform_console();

  if reason is null or char_length(reason) < 5 then
    raise exception 'reason is required (min 5 characters)' using errcode = '22023';
  end if;

  if not exists (select 1 from public.tenants where id = p_tenant_id) then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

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
  perform public.require_platform_console();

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
  perform public.require_platform_console();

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
  perform public.require_platform_console();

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
