-- Phase 1: flat import + invite codes

create extension if not exists "pgcrypto";

-- Optimistic concurrency on flats
alter table public.flats
  add column if not exists version int not null default 1;

-- ---------------------------------------------------------------------------
-- Import flats (dry-run or commit). Commit only when every row is clean.
-- p_rows: [{ "block": "A", "number": "A101", "floor": 1 }, ...]
-- ---------------------------------------------------------------------------

create or replace function public.import_flats_v1(
  p_tenant_id uuid,
  p_rows jsonb,
  p_commit boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  row_json jsonb;
  i int := 0;
  errors jsonb := '[]'::jsonb;
  block_name text;
  flat_number text;
  floor_num int;
  block_id uuid;
  created_count int := 0;
  seen text[] := '{}';
  key text;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_rows is null or jsonb_typeof(p_rows) <> 'array' then
    raise exception 'rows must be a JSON array' using errcode = '22023';
  end if;

  if jsonb_array_length(p_rows) = 0 then
    return jsonb_build_object('ok', false, 'errors', jsonb_build_array(
      jsonb_build_object('row', 0, 'message', 'No rows to import')
    ), 'created', 0);
  end if;

  if jsonb_array_length(p_rows) > 2000 then
    raise exception 'too many rows (max 2000)' using errcode = '22023';
  end if;

  for row_json in select * from jsonb_array_elements(p_rows)
  loop
    i := i + 1;
    block_name := nullif(trim(coalesce(row_json ->> 'block', '')), '');
    flat_number := nullif(trim(coalesce(row_json ->> 'number', '')), '');
    begin
      floor_num := nullif(trim(coalesce(row_json ->> 'floor', '')), '')::int;
    exception when others then
      errors := errors || jsonb_build_array(
        jsonb_build_object('row', i, 'message', 'Floor must be a number')
      );
      continue;
    end;

    if flat_number is null then
      errors := errors || jsonb_build_array(
        jsonb_build_object('row', i, 'message', 'Flat number is required')
      );
      continue;
    end if;

    key := lower(flat_number);
    if key = any (seen) then
      errors := errors || jsonb_build_array(
        jsonb_build_object('row', i, 'message', 'Duplicate flat number in file')
      );
      continue;
    end if;
    seen := array_append(seen, key);

    if exists (
      select 1 from public.flats f
      where f.tenant_id = p_tenant_id and lower(f.number) = key
    ) then
      errors := errors || jsonb_build_array(
        jsonb_build_object('row', i, 'message', 'Flat already exists')
      );
      continue;
    end if;
  end loop;

  if jsonb_array_length(errors) > 0 then
    return jsonb_build_object('ok', false, 'errors', errors, 'created', 0);
  end if;

  if not p_commit then
    return jsonb_build_object(
      'ok', true,
      'errors', '[]'::jsonb,
      'created', 0,
      'would_create', jsonb_array_length(p_rows)
    );
  end if;

  i := 0;
  for row_json in select * from jsonb_array_elements(p_rows)
  loop
    i := i + 1;
    block_name := nullif(trim(coalesce(row_json ->> 'block', '')), '');
    flat_number := trim(row_json ->> 'number');
    floor_num := nullif(trim(coalesce(row_json ->> 'floor', '')), '')::int;
    block_id := null;

    if block_name is not null then
      insert into public.blocks (tenant_id, name)
      values (p_tenant_id, block_name)
      on conflict (tenant_id, name) do update set name = excluded.name
      returning id into block_id;

      if block_id is null then
        select id into block_id
        from public.blocks
        where tenant_id = p_tenant_id and name = block_name;
      end if;
    end if;

    insert into public.flats (tenant_id, block_id, number, floor)
    values (p_tenant_id, block_id, flat_number, floor_num);
    created_count := created_count + 1;
  end loop;

  perform public.update_checklist_v1(p_tenant_id, 'flats_added', true);

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'import_flats', created_count::text);

  return jsonb_build_object('ok', true, 'errors', '[]'::jsonb, 'created', created_count);
end;
$$;

revoke all on function public.import_flats_v1(uuid, jsonb, boolean) from public;
grant execute on function public.import_flats_v1(uuid, jsonb, boolean) to authenticated;

-- ---------------------------------------------------------------------------
-- Create invite codes (plain code returned once; only hash stored)
-- ---------------------------------------------------------------------------

create or replace function public.create_invites_v1(
  p_tenant_id uuid,
  p_flat_ids uuid[] default null,
  p_role public.app_role default 'owner'
)
returns jsonb
language plpgsql
security definer
set search_path = public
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
    -- Invalidate unused invites for this flat+role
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

-- List flats for manage screens
create or replace function public.list_flats_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_platform_admin() and not public.is_tenant_member(p_tenant_id) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  return coalesce(
    (
      select jsonb_agg(
        jsonb_build_object(
          'id', f.id,
          'number', f.number,
          'floor', f.floor,
          'block', b.name,
          'version', f.version
        )
        order by b.name nulls last, f.number
      )
      from public.flats f
      left join public.blocks b on b.id = f.block_id
      where f.tenant_id = p_tenant_id
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_flats_v1(uuid) from public;
grant execute on function public.list_flats_v1(uuid) to authenticated;
