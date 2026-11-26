-- Society profile, person profile, people directory, office (non-resident) invites

-- Person phone on users
alter table public.users
  add column if not exists phone text;

alter table public.users
  drop constraint if exists users_phone_len;
alter table public.users
  add constraint users_phone_len check (phone is null or char_length(phone) <= 20);

-- One office (null-flat) membership per user per tenant
create unique index if not exists memberships_user_tenant_no_flat_uidx
  on public.memberships (user_id, tenant_id)
  where flat_id is null;

-- Label keys for new manage screens
insert into public.label_keys (key, group_name, default_text, description) values
  ('nav_society_settings', 'nav', 'Society settings', 'Manage society profile'),
  ('nav_people', 'nav', 'People', 'Manage people directory'),
  ('nav_profile', 'nav', 'My profile', 'Personal profile')
on conflict (key) do nothing;

-- ---------------------------------------------------------------------------
-- Society profile
-- ---------------------------------------------------------------------------

create or replace function public.update_society_profile_v1(
  p_tenant_id uuid,
  p_name text,
  p_address text default null,
  p_office_phone text default null,
  p_office_email text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  new_name text := trim(coalesce(p_name, ''));
  addr text := nullif(trim(coalesce(p_address, '')), '');
  phone text := nullif(trim(coalesce(p_office_phone, '')), '');
  email text := nullif(trim(coalesce(p_office_email, '')), '');
  t public.tenants;
  profile jsonb;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if char_length(new_name) < 2 then
    raise exception 'name required' using errcode = '22023';
  end if;

  if phone is not null and char_length(phone) > 20 then
    raise exception 'office phone too long' using errcode = '22023';
  end if;

  if email is not null and (char_length(email) > 120 or position('@' in email) < 2) then
    raise exception 'invalid office email' using errcode = '22023';
  end if;

  select * into t from public.tenants where id = p_tenant_id for update;
  if not found then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  profile := jsonb_build_object(
    'address', addr,
    'phone', phone,
    'email', email,
    'updated_at', now(),
    'updated_by', uid
  );

  update public.tenants
  set name = new_name,
      settings = jsonb_set(
        coalesce(settings, '{}'::jsonb) || jsonb_build_object('address', addr),
        '{profile}',
        profile,
        true
      )
  where id = p_tenant_id
  returning * into t;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'update_society_profile', new_name);

  return jsonb_build_object(
    'id', t.id,
    'name', t.name,
    'slug', t.slug,
    'state', t.state,
    'profile', jsonb_build_object(
      'name', t.name,
      'address', addr,
      'phone', phone,
      'email', email,
      'preset', t.settings ->> 'preset'
    )
  );
end;
$$;

revoke all on function public.update_society_profile_v1(uuid, text, text, text, text) from public;
grant execute on function public.update_society_profile_v1(uuid, text, text, text, text) to authenticated;

-- ---------------------------------------------------------------------------
-- Person profile
-- ---------------------------------------------------------------------------

create or replace function public.update_my_profile_v1(
  p_name text default null,
  p_phone text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  new_name text := nullif(trim(coalesce(p_name, '')), '');
  new_phone text := nullif(trim(coalesce(p_phone, '')), '');
  u public.users;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if p_name is not null and new_name is null then
    raise exception 'name required' using errcode = '22023';
  end if;

  if new_phone is not null and char_length(new_phone) > 20 then
    raise exception 'phone too long' using errcode = '22023';
  end if;

  insert into public.users (id)
  values (uid)
  on conflict (id) do nothing;

  update public.users
  set name = case when p_name is null then name else new_name end,
      phone = case when p_phone is null then phone else new_phone end
  where id = uid
  returning * into u;

  return jsonb_build_object(
    'id', u.id,
    'name', u.name,
    'phone', u.phone,
    'avatar_url', u.avatar_url
  );
end;
$$;

revoke all on function public.update_my_profile_v1(text, text) from public;
grant execute on function public.update_my_profile_v1(text, text) to authenticated;

-- ---------------------------------------------------------------------------
-- Context: profile + user.phone
-- ---------------------------------------------------------------------------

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
  profile jsonb := null;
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

    profile := jsonb_build_object(
      'name', t_row.name,
      'address', coalesce(
        t_row.settings #>> '{profile,address}',
        t_row.settings ->> 'address'
      ),
      'phone', t_row.settings #>> '{profile,phone}',
      'email', t_row.settings #>> '{profile,email}',
      'preset', t_row.settings ->> 'preset'
    );
  end if;

  result := jsonb_build_object(
    'user', jsonb_build_object(
      'id', uid,
      'name', u_row.name,
      'phone', u_row.phone,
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
      'settings', t_row.settings,
      'profile', profile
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

-- ---------------------------------------------------------------------------
-- People directory
-- ---------------------------------------------------------------------------

create or replace function public.list_people_v1(
  p_tenant_id uuid,
  p_query text default null,
  p_filter text default 'all'
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  q text := nullif(trim(lower(coalesce(p_query, ''))), '');
  filt text := lower(trim(coalesce(p_filter, 'all')));
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if filt not in ('all', 'residents', 'office', 'security', 'suspended') then
    raise exception 'invalid filter' using errcode = '22023';
  end if;

  return coalesce(
    (
      select jsonb_agg(to_jsonb(x) order by x.sort_name, x.flat_number nulls first)
      from (
        select
          m.id as membership_id,
          m.user_id,
          m.flat_id,
          f.number as flat_number,
          m.status,
          u.name,
          u.phone,
          coalesce((
            select jsonb_agg(mr.role order by mr.role)
            from public.membership_roles mr
            where mr.membership_id = m.id
          ), '[]'::jsonb) as roles,
          lower(coalesce(u.name, u.phone, m.id::text)) as sort_name,
          exists (
            select 1 from public.membership_roles mr
            where mr.membership_id = m.id and mr.role = 'security'
          ) as is_security,
          (m.flat_id is not null) as is_resident
        from public.memberships m
        join public.users u on u.id = m.user_id
        left join public.flats f on f.id = m.flat_id
        where m.tenant_id = p_tenant_id
          and (
            q is null
            or lower(coalesce(u.name, '')) like '%' || q || '%'
            or lower(coalesce(u.phone, '')) like '%' || q || '%'
            or lower(coalesce(f.number, '')) like '%' || q || '%'
          )
          and (
            filt = 'all'
            or (filt = 'residents' and m.flat_id is not null and m.status = 'active')
            or (
              filt = 'office'
              and m.flat_id is null
              and m.status = 'active'
              and exists (
                select 1 from public.membership_roles mr
                where mr.membership_id = m.id
                  and mr.role in ('admin', 'committee', 'staff')
              )
            )
            or (
              filt = 'security'
              and exists (
                select 1 from public.membership_roles mr
                where mr.membership_id = m.id and mr.role = 'security'
              )
            )
            or (filt = 'suspended' and m.status = 'suspended')
          )
      ) x
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_people_v1(uuid, text, text) from public;
grant execute on function public.list_people_v1(uuid, text, text) to authenticated;

-- ---------------------------------------------------------------------------
-- Office (non-resident) invites
-- ---------------------------------------------------------------------------

create or replace function public.invite_office_v1(
  p_tenant_id uuid,
  p_role public.app_role,
  p_label text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  code text;
  v_code_hash text;
  invite_id uuid;
  label text := nullif(trim(coalesce(p_label, '')), '');
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_role not in ('admin', 'committee', 'staff') then
    raise exception 'office invite role must be admin, committee, or staff' using errcode = '22023';
  end if;

  if not exists (select 1 from public.tenants where id = p_tenant_id) then
    raise exception 'tenant not found' using errcode = 'P0002';
  end if;

  -- Invalidate prior pending office invites for same role
  update public.invites
  set used_at = coalesce(used_at, now()),
      expires_at = least(expires_at, now())
  where tenant_id = p_tenant_id
    and flat_id is null
    and role = p_role
    and used_at is null
    and expires_at > now();

  code := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8));
  v_code_hash := encode(digest(code, 'sha256'), 'hex');

  insert into public.invites (tenant_id, flat_id, role, code_hash, label, created_by)
  values (
    p_tenant_id,
    null,
    p_role,
    v_code_hash,
    coalesce(label, p_role::text),
    uid
  )
  returning id into invite_id;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'invite_office', p_role::text);

  return jsonb_build_object(
    'invite_id', invite_id,
    'role', p_role,
    'label', coalesce(label, p_role::text),
    'code', code,
    'flat_id', null
  );
end;
$$;

revoke all on function public.invite_office_v1(uuid, public.app_role, text) from public;
grant execute on function public.invite_office_v1(uuid, public.app_role, text) to authenticated;

create or replace function public.list_office_invites_v1(p_tenant_id uuid)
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
          'id', i.id,
          'role', i.role,
          'label', i.label,
          'expires_at', i.expires_at,
          'created_at', i.created_at
        )
        order by i.created_at desc
      )
      from public.invites i
      where i.tenant_id = p_tenant_id
        and i.flat_id is null
        and i.used_at is null
        and i.expires_at > now()
        and i.role in ('admin', 'committee', 'staff')
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_office_invites_v1(uuid) from public;
grant execute on function public.list_office_invites_v1(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Membership roles / status (office roles only for role edits)
-- ---------------------------------------------------------------------------

create or replace function public.set_membership_roles_v1(
  p_tenant_id uuid,
  p_membership_id uuid,
  p_add public.app_role[] default null,
  p_remove public.app_role[] default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  m public.memberships;
  r public.app_role;
  admin_count int;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into m from public.memberships
  where id = p_membership_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'membership not found' using errcode = 'P0002';
  end if;

  if p_add is not null then
    foreach r in array p_add loop
      if r not in ('admin', 'committee', 'staff') then
        raise exception 'can only add admin, committee, or staff' using errcode = '22023';
      end if;
      insert into public.membership_roles (membership_id, role)
      values (m.id, r)
      on conflict do nothing;
    end loop;
  end if;

  if p_remove is not null then
    foreach r in array p_remove loop
      if r not in ('admin', 'committee', 'staff') then
        raise exception 'can only remove admin, committee, or staff' using errcode = '22023';
      end if;
      if r = 'admin' then
        select count(*)::int into admin_count
        from public.memberships mx
        join public.membership_roles mr on mr.membership_id = mx.id
        where mx.tenant_id = p_tenant_id
          and mx.status = 'active'
          and mr.role = 'admin'
          and mx.id <> m.id;
        if admin_count < 1 then
          raise exception 'cannot remove the last admin' using errcode = '22023';
        end if;
      end if;
      delete from public.membership_roles
      where membership_id = m.id and role = r;
    end loop;
  end if;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'set_membership_roles', m.id::text);

  return jsonb_build_object(
    'membership_id', m.id,
    'roles', coalesce((
      select jsonb_agg(mr.role order by mr.role)
      from public.membership_roles mr
      where mr.membership_id = m.id
    ), '[]'::jsonb)
  );
end;
$$;

revoke all on function public.set_membership_roles_v1(uuid, uuid, public.app_role[], public.app_role[]) from public;
grant execute on function public.set_membership_roles_v1(uuid, uuid, public.app_role[], public.app_role[]) to authenticated;

create or replace function public.set_membership_status_v1(
  p_tenant_id uuid,
  p_membership_id uuid,
  p_status public.membership_status
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  m public.memberships;
  admin_count int;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_status not in ('active', 'suspended') then
    raise exception 'status must be active or suspended' using errcode = '22023';
  end if;

  select * into m from public.memberships
  where id = p_membership_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'membership not found' using errcode = 'P0002';
  end if;

  if p_status = 'suspended'
     and exists (
       select 1 from public.membership_roles mr
       where mr.membership_id = m.id and mr.role = 'admin'
     ) then
    select count(*)::int into admin_count
    from public.memberships mx
    join public.membership_roles mr on mr.membership_id = mx.id
    where mx.tenant_id = p_tenant_id
      and mx.status = 'active'
      and mr.role = 'admin'
      and mx.id <> m.id;
    if admin_count < 1 then
      raise exception 'cannot suspend the last admin' using errcode = '22023';
    end if;
  end if;

  update public.memberships
  set status = p_status
  where id = m.id
  returning * into m;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'set_membership_status:' || p_status::text, m.id::text);

  return jsonb_build_object(
    'membership_id', m.id,
    'status', m.status
  );
end;
$$;

revoke all on function public.set_membership_status_v1(uuid, uuid, public.membership_status) from public;
grant execute on function public.set_membership_status_v1(uuid, uuid, public.membership_status) to authenticated;
