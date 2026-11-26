-- pgcrypto lives in extensions on Supabase; SECURITY DEFINER funcs with
-- search_path = public cannot see digest/crypt/gen_salt.

create or replace function public.create_invites_v1(
  p_tenant_id uuid,
  p_flat_ids uuid[] default null,
  p_role public.app_role default 'owner'
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  flat record;
  code text;
  code_hash text;
  invite_id uuid;
  results jsonb := '[]'::jsonb;
  n int := 0;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_role not in ('owner', 'family', 'tenant') then
    raise exception 'invite role must be owner, family, or tenant' using errcode = '22023';
  end if;

  for flat in
    select f.id, f.number
    from public.flats f
    where f.tenant_id = p_tenant_id
      and (p_flat_ids is null or f.id = any (p_flat_ids))
    order by f.number
  loop
    update public.invites
    set used_at = coalesce(used_at, now()),
        expires_at = least(expires_at, now())
    where tenant_id = p_tenant_id
      and flat_id = flat.id
      and role = p_role
      and used_at is null
      and expires_at > now();

    code := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8));
    code_hash := encode(digest(code, 'sha256'), 'hex');

    insert into public.invites (tenant_id, flat_id, role, code_hash, label, created_by)
    values (p_tenant_id, flat.id, p_role, code_hash, flat.number, uid)
    returning id into invite_id;

    results := results || jsonb_build_array(
      jsonb_build_object(
        'invite_id', invite_id,
        'flat_id', flat.id,
        'flat_number', flat.number,
        'role', p_role,
        'code', code
      )
    );
    n := n + 1;
  end loop;

  if n > 0 then
    perform public.update_checklist_v1(p_tenant_id, 'residents_invited', true);
    insert into public.audit_log (tenant_id, actor_id, action, target)
    values (p_tenant_id, uid, 'create_invites', n::text);
  end if;

  return jsonb_build_object('count', n, 'invites', results);
end;
$$;

revoke all on function public.create_invites_v1(uuid, uuid[], public.app_role) from public;
grant execute on function public.create_invites_v1(uuid, uuid[], public.app_role) to authenticated;

create or replace function public.join_with_invite_v1(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  normalized text;
  code_hash text;
  inv public.invites%rowtype;
  membership_id uuid;
  tenant_name text;
  flat_number text;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  normalized := upper(trim(coalesce(p_code, '')));
  if length(normalized) < 6 then
    raise exception 'invalid invite code' using errcode = '22023';
  end if;

  code_hash := encode(digest(normalized, 'sha256'), 'hex');

  select * into inv
  from public.invites i
  where i.code_hash = code_hash
  for update;

  if inv.id is null then
    raise exception 'invite not found' using errcode = 'P0002';
  end if;

  if inv.used_at is not null then
    raise exception 'invite already used' using errcode = '23505';
  end if;

  if inv.expires_at <= now() then
    raise exception 'invite expired' using errcode = '22023';
  end if;

  insert into public.users (id, name)
  values (
    uid,
    coalesce(
      (select name from public.users where id = uid),
      (select email from auth.users where id = uid)
    )
  )
  on conflict (id) do nothing;

  if exists (
    select 1
    from public.memberships m
    where m.user_id = uid
      and m.tenant_id = inv.tenant_id
      and m.flat_id is not distinct from inv.flat_id
      and m.status = 'active'
  ) then
    update public.invites set used_at = now() where id = inv.id;
    select t.name into tenant_name from public.tenants t where t.id = inv.tenant_id;
    select f.number into flat_number from public.flats f where f.id = inv.flat_id;
    return jsonb_build_object(
      'tenant_id', inv.tenant_id,
      'tenant_name', tenant_name,
      'flat_id', inv.flat_id,
      'flat_number', flat_number,
      'role', inv.role,
      'already_member', true
    );
  end if;

  insert into public.memberships (user_id, tenant_id, flat_id, status)
  values (uid, inv.tenant_id, inv.flat_id, 'active')
  returning id into membership_id;

  insert into public.membership_roles (membership_id, role)
  values (membership_id, inv.role)
  on conflict do nothing;

  update public.invites
  set used_at = now()
  where id = inv.id;

  select t.name into tenant_name from public.tenants t where t.id = inv.tenant_id;
  select f.number into flat_number from public.flats f where f.id = inv.flat_id;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (inv.tenant_id, uid, 'join_invite', coalesce(flat_number, inv.id::text));

  return jsonb_build_object(
    'tenant_id', inv.tenant_id,
    'tenant_name', tenant_name,
    'flat_id', inv.flat_id,
    'flat_number', flat_number,
    'role', inv.role,
    'already_member', false
  );
end;
$$;

revoke all on function public.join_with_invite_v1(text) from public;
grant execute on function public.join_with_invite_v1(text) to authenticated;

create or replace function public.set_pin_v1(p_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  digits text;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  digits := trim(coalesce(p_pin, ''));
  if digits !~ '^[0-9]{6}$' then
    raise exception 'PIN must be 6 digits' using errcode = '22023';
  end if;

  insert into public.users (id)
  values (uid)
  on conflict (id) do nothing;

  update public.users
  set pin_hash = crypt(digits, gen_salt('bf'))
  where id = uid;

  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.set_pin_v1(text) from public;
grant execute on function public.set_pin_v1(text) to authenticated;
