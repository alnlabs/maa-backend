-- Fix ambiguous code_hash (PL/pgSQL variable vs invites.code_hash column).

create or replace function public.join_with_invite_v1(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  uid uuid := auth.uid();
  normalized text;
  v_code_hash text;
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

  v_code_hash := encode(digest(normalized, 'sha256'), 'hex');

  select * into inv
  from public.invites i
  where i.code_hash = v_code_hash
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
      (select u.name from public.users u where u.id = uid),
      (select au.email from auth.users au where au.id = uid)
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
