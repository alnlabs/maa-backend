-- Tenant data export + society-initiated deletion / recover (purge job later)

create or replace function public.export_tenant_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  t public.tenants;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into t from public.tenants where id = p_tenant_id;
  if not found then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  return jsonb_build_object(
    'exported_at', now(),
    'tenant', jsonb_build_object(
      'id', t.id,
      'name', t.name,
      'slug', t.slug,
      'state', t.state,
      'trial_ends_at', t.trial_ends_at,
      'created_at', t.created_at,
      'settings', t.settings
    ),
    'flats', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'id', f.id,
            'block', b.name,
            'number', f.number,
            'floor', f.floor
          )
          order by b.name, f.number
        )
        from public.flats f
        left join public.blocks b on b.id = f.block_id
        where f.tenant_id = p_tenant_id
      ),
      '[]'::jsonb
    ),
    'memberships', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'membership_id', m.id,
            'user_id', m.user_id,
            'flat_number', f.number,
            'status', m.status,
            'roles', coalesce(
              (
                select jsonb_agg(mr.role order by mr.role)
                from public.membership_roles mr
                where mr.membership_id = m.id
              ),
              '[]'::jsonb
            ),
            'created_at', m.created_at
          )
          order by f.number nulls last, m.created_at
        )
        from public.memberships m
        left join public.flats f on f.id = m.flat_id
        where m.tenant_id = p_tenant_id
      ),
      '[]'::jsonb
    ),
    'ledger', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'id', e.id,
            'flat_number', f.number,
            'entry_type', e.entry_type,
            'amount_paise', e.amount_paise,
            'ref', e.ref,
            'note', e.note,
            'created_at', e.created_at
          )
          order by e.created_at
        )
        from (
          select *
          from public.ledger_entries
          where tenant_id = p_tenant_id
          order by created_at
          limit 10000
        ) e
        left join public.flats f on f.id = e.flat_id
      ),
      '[]'::jsonb
    ),
    'balances', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'flat_number', f.number,
            'balance_paise', b.balance_paise
          )
          order by f.number
        )
        from public.flat_dues_balances b
        join public.flats f on f.id = b.flat_id
        where b.tenant_id = p_tenant_id
      ),
      '[]'::jsonb
    ),
    'visitors', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'id', v.id,
            'flat_number', f.number,
            'name', v.name,
            'phone', v.phone,
            'purpose', v.purpose,
            'status', v.status,
            'created_at', v.created_at
          )
          order by v.created_at desc
        )
        from (
          select *
          from public.visitors
          where tenant_id = p_tenant_id
          order by created_at desc
          limit 5000
        ) v
        left join public.flats f on f.id = v.flat_id
      ),
      '[]'::jsonb
    ),
    'requests', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'id', r.id,
            'flat_number', f.number,
            'title', r.title,
            'status', r.status,
            'created_at', r.created_at
          )
          order by r.created_at desc
        )
        from (
          select *
          from public.requests
          where tenant_id = p_tenant_id
          order by created_at desc
          limit 5000
        ) r
        left join public.flats f on f.id = r.flat_id
      ),
      '[]'::jsonb
    ),
    'notices', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'id', n.id,
            'title', n.title,
            'pinned', n.pinned,
            'created_at', n.created_at
          )
          order by n.created_at desc
        )
        from (
          select *
          from public.notices
          where tenant_id = p_tenant_id
          order by created_at desc
          limit 2000
        ) n
      ),
      '[]'::jsonb
    ),
    'label_overrides', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'key', tl.key,
            'lang', tl.lang,
            'text', tl.text,
            'status', tl.status
          )
          order by tl.key
        )
        from public.tenant_labels tl
        where tl.tenant_id = p_tenant_id
          and tl.text is not null
      ),
      '[]'::jsonb
    )
  );
end;
$$;

revoke all on function public.export_tenant_v1(uuid) from public;
grant execute on function public.export_tenant_v1(uuid) to authenticated;

create or replace function public.request_tenant_deletion_v1(
  p_tenant_id uuid,
  p_reason text,
  p_recoverable_days int default 30
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  reason text := nullif(trim(coalesce(p_reason, '')), '');
  days int := greatest(7, least(coalesce(p_recoverable_days, 30), 60));
  t public.tenants;
  recoverable_until timestamptz;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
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
    raise exception 'tenant already deleted' using errcode = '22023';
  end if;

  recoverable_until := now() + make_interval(days => days);

  update public.tenants
  set state = 'pending_deletion',
      settings = jsonb_set(
        coalesce(settings, '{}'::jsonb),
        '{deletion}',
        jsonb_build_object(
          'requested_at', now(),
          'requested_by', uid,
          'reason', reason,
          'recoverable_until', recoverable_until
        ),
        true
      )
  where id = p_tenant_id
  returning * into t;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'request_deletion', reason);

  if public.is_platform_admin() then
    insert into public.platform_audit (actor_id, tenant_id, action, reason)
    values (uid, p_tenant_id, 'request_deletion', reason);
  end if;

  return jsonb_build_object(
    'id', t.id,
    'state', t.state,
    'recoverable_until', recoverable_until
  );
end;
$$;

revoke all on function public.request_tenant_deletion_v1(uuid, text, int) from public;
grant execute on function public.request_tenant_deletion_v1(uuid, text, int) to authenticated;

create or replace function public.recover_tenant_v1(
  p_tenant_id uuid,
  p_reason text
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
  next_state public.tenant_state;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if reason is null or char_length(reason) < 5 then
    raise exception 'reason is required (min 5 characters)' using errcode = '22023';
  end if;

  select * into t from public.tenants where id = p_tenant_id for update;
  if not found then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  if t.state <> 'pending_deletion' then
    raise exception 'tenant is not pending deletion' using errcode = '22023';
  end if;

  until_at := nullif(t.settings #>> '{deletion,recoverable_until}', '')::timestamptz;
  if until_at is not null and until_at < now() and not public.is_platform_admin() then
    raise exception 'recovery window expired' using errcode = '22023';
  end if;

  next_state := case
    when t.trial_ends_at is not null and t.trial_ends_at > now() then 'trial'::public.tenant_state
    else 'active'::public.tenant_state
  end;

  update public.tenants
  set state = next_state,
      settings = coalesce(settings, '{}'::jsonb) - 'deletion'
  where id = p_tenant_id
  returning * into t;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'recover_tenant', reason);

  if public.is_platform_admin() then
    insert into public.platform_audit (actor_id, tenant_id, action, reason)
    values (uid, p_tenant_id, 'recover_tenant', reason);
  end if;

  return jsonb_build_object('id', t.id, 'state', t.state);
end;
$$;

revoke all on function public.recover_tenant_v1(uuid, text) from public;
grant execute on function public.recover_tenant_v1(uuid, text) to authenticated;

-- Read-only society when pending deletion (platform still full access)
create or replace function public.can_use(
  p_tenant_id uuid,
  p_feature text,
  p_action text default 'view'
)
returns boolean
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  roles public.app_role[];
  lvl public.access_level;
  need public.access_level;
  tstate public.tenant_state;
begin
  if public.is_platform_admin() then
    return true;
  end if;

  if not public.is_tenant_member(p_tenant_id) then
    return false;
  end if;

  select state into tstate from public.tenants where id = p_tenant_id;
  if tstate in ('deleted') then
    return false;
  end if;

  -- During pending deletion: view ok, manage blocked (export uses its own RPC)
  if tstate = 'pending_deletion' and lower(coalesce(p_action, 'view')) = 'manage' then
    return false;
  end if;

  if not public.plan_allows(p_tenant_id, p_feature) then
    return false;
  end if;

  if not public.feature_enabled(p_tenant_id, p_feature) then
    return false;
  end if;

  if p_feature = 'gate' then
    roles := public.member_roles(p_tenant_id);
    if not ('security' = any (roles) or 'admin' = any (roles)) then
      return false;
    end if;
  end if;

  roles := public.member_roles(p_tenant_id);
  if 'admin' = any (roles) then
    return true;
  end if;

  need := case when lower(p_action) = 'manage' then 'manage'::public.access_level else 'view'::public.access_level end;

  select max(rp.level) into lvl
  from public.role_permissions rp
  where rp.tenant_id = p_tenant_id
    and rp.feature_key = p_feature
    and rp.role = any (roles);

  if lvl is null then
    return false;
  end if;

  if need = 'manage' then
    return lvl = 'manage';
  end if;

  return lvl in ('view', 'manage');
end;
$$;

revoke all on function public.can_use(uuid, text, text) from public;
grant execute on function public.can_use(uuid, text, text) to authenticated;

-- Align platform lifecycle start_deletion with recoverable window metadata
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

revoke all on function public.set_tenant_lifecycle_v1(uuid, text, text, int) from public;
grant execute on function public.set_tenant_lifecycle_v1(uuid, text, text, int) to authenticated;
