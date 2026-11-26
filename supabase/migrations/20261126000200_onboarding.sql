-- Phase 1: society onboarding — create society, presets, invites scaffold, checklist.

-- ---------------------------------------------------------------------------
-- Invites (join codes)
-- ---------------------------------------------------------------------------

create table public.invites (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  flat_id uuid references public.flats (id) on delete set null,
  role public.app_role not null default 'owner',
  code_hash text not null,
  label text,
  expires_at timestamptz not null default (now() + interval '14 days'),
  used_at timestamptz,
  created_by uuid references public.users (id),
  created_at timestamptz not null default now()
);

create index invites_tenant_id_idx on public.invites (tenant_id);
create unique index invites_code_hash_uidx on public.invites (code_hash);

alter table public.invites enable row level security;

create policy invites_select on public.invites
  for select to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  );

create policy invites_write on public.invites
  for all to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  )
  with check (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  );

grant select, insert, update on public.invites to authenticated;

-- ---------------------------------------------------------------------------
-- Slug helper
-- ---------------------------------------------------------------------------

create or replace function public.slugify(p_text text)
returns text
language sql
immutable
as $$
  select trim(both '-' from regexp_replace(lower(coalesce(p_text, '')), '[^a-z0-9]+', '-', 'g'));
$$;

-- ---------------------------------------------------------------------------
-- Apply feature preset
-- ---------------------------------------------------------------------------

create or replace function public.apply_preset_v1(p_tenant_id uuid, p_preset text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  features text[];
  role_rows record;
begin
  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id)))
     and not exists (
       select 1 from public.tenants t
       where t.id = p_tenant_id and t.owner_user_id = auth.uid()
     ) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_preset = 'small_building' then
    features := array['home', 'requests', 'notices', 'dues', 'onboarding'];
  elsif p_preset = 'gated_community' then
    features := array['home', 'visitors', 'gate', 'requests', 'notices', 'dues', 'onboarding'];
  else
    raise exception 'unknown preset: %', p_preset using errcode = '22023';
  end if;

  delete from public.tenant_features where tenant_id = p_tenant_id;
  insert into public.tenant_features (tenant_id, feature_key, enabled)
  select p_tenant_id, f, true from unnest(features) as f;

  delete from public.role_permissions where tenant_id = p_tenant_id;

  -- Conservative defaults shared by both presets
  insert into public.role_permissions (tenant_id, role, feature_key, level)
  select p_tenant_id, x.role, x.feature, x.level
  from (values
    ('owner'::public.app_role, 'home', 'view'::public.access_level),
    ('owner', 'requests', 'manage'),
    ('owner', 'notices', 'view'),
    ('owner', 'dues', 'view'),
    ('family', 'home', 'view'),
    ('family', 'requests', 'manage'),
    ('family', 'notices', 'view'),
    ('family', 'dues', 'view'),
    ('tenant', 'home', 'view'),
    ('tenant', 'requests', 'manage'),
    ('tenant', 'notices', 'view'),
    ('tenant', 'dues', 'view'),
    ('admin', 'home', 'manage'),
    ('admin', 'requests', 'manage'),
    ('admin', 'notices', 'manage'),
    ('admin', 'dues', 'manage'),
    ('admin', 'onboarding', 'manage'),
    ('staff', 'requests', 'manage'),
    ('committee', 'notices', 'manage'),
    ('committee', 'requests', 'view')
  ) as x(role, feature, level);

  if p_preset = 'gated_community' then
    insert into public.role_permissions (tenant_id, role, feature_key, level)
    values
      (p_tenant_id, 'owner', 'visitors', 'manage'),
      (p_tenant_id, 'family', 'visitors', 'manage'),
      (p_tenant_id, 'tenant', 'visitors', 'manage'),
      (p_tenant_id, 'admin', 'visitors', 'manage'),
      (p_tenant_id, 'admin', 'gate', 'manage'),
      (p_tenant_id, 'security', 'gate', 'manage'),
      (p_tenant_id, 'security', 'visitors', 'view');
  end if;

  update public.tenants
  set settings = coalesce(settings, '{}'::jsonb) || jsonb_build_object('preset', p_preset)
  where id = p_tenant_id;
end;
$$;

revoke all on function public.apply_preset_v1(uuid, text) from public;
grant execute on function public.apply_preset_v1(uuid, text) to authenticated;

-- ---------------------------------------------------------------------------
-- Create society
-- ---------------------------------------------------------------------------

create or replace function public.create_society_v1(
  p_name text,
  p_preset text default 'gated_community',
  p_address text default null,
  p_flat_count int default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  base_slug text;
  final_slug text;
  n int := 0;
  tenant_id uuid;
  membership_id uuid;
  starter_plan uuid;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if length(trim(coalesce(p_name, ''))) < 2 then
    raise exception 'name required' using errcode = '22023';
  end if;

  insert into public.users (id, name)
  values (uid, coalesce((select name from public.users where id = uid), 'Admin'))
  on conflict (id) do nothing;

  select id into starter_plan from public.plans where key = 'starter' limit 1;

  base_slug := public.slugify(p_name);
  if base_slug = '' then
    base_slug := 'society';
  end if;
  final_slug := base_slug;
  while exists (select 1 from public.tenants where slug = final_slug) loop
    n := n + 1;
    final_slug := base_slug || '-' || n::text;
  end loop;

  insert into public.tenants (name, slug, state, owner_user_id, plan_id, trial_ends_at, settings)
  values (
    trim(p_name),
    final_slug,
    'trial',
    uid,
    starter_plan,
    now() + interval '30 days',
    jsonb_build_object(
      'address', nullif(trim(coalesce(p_address, '')), ''),
      'flat_count', p_flat_count,
      'checklist', jsonb_build_object(
        'flats_added', false,
        'residents_invited', false,
        'guard_added', false,
        'first_notice', false,
        'first_visitor', false
      )
    )
  )
  returning id into tenant_id;

  insert into public.memberships (id, user_id, tenant_id, flat_id, status)
  values (gen_random_uuid(), uid, tenant_id, null, 'active')
  returning id into membership_id;

  insert into public.membership_roles (membership_id, role)
  values (membership_id, 'admin');

  perform public.apply_preset_v1(tenant_id, coalesce(nullif(p_preset, ''), 'gated_community'));

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (tenant_id, uid, 'create_society', final_slug);

  return jsonb_build_object(
    'tenant_id', tenant_id,
    'slug', final_slug,
    'name', trim(p_name),
    'preset', coalesce(nullif(p_preset, ''), 'gated_community')
  );
end;
$$;

revoke all on function public.create_society_v1(text, text, text, int) from public;
grant execute on function public.create_society_v1(text, text, text, int) to authenticated;

-- ---------------------------------------------------------------------------
-- Checklist update
-- ---------------------------------------------------------------------------

create or replace function public.update_checklist_v1(
  p_tenant_id uuid,
  p_key text,
  p_done boolean default true
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  checklist jsonb;
begin
  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_key not in ('flats_added', 'residents_invited', 'guard_added', 'first_notice', 'first_visitor') then
    raise exception 'unknown checklist key' using errcode = '22023';
  end if;

  update public.tenants
  set settings = jsonb_set(
    coalesce(settings, '{}'::jsonb),
    array['checklist', p_key],
    to_jsonb(p_done),
    true
  )
  where id = p_tenant_id
  returning settings -> 'checklist' into checklist;

  return coalesce(checklist, '{}'::jsonb);
end;
$$;

revoke all on function public.update_checklist_v1(uuid, text, boolean) from public;
grant execute on function public.update_checklist_v1(uuid, text, boolean) to authenticated;

-- Allow tenant insert via RPC only; keep direct insert restricted.
-- create_society is security definer so it bypasses RLS for insert.
