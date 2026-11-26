-- Phase 0 foundation: tenant-first schema, RLS pattern, can_use, get_my_context_v1.
-- Fresh SaaS build. No legacy single-society assumptions.

create extension if not exists "pgcrypto";

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------

create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- Current auth user as uuid (null if anon)
create or replace function public.requesting_user_id()
returns uuid
language sql
stable
as $$
  select auth.uid();
$$;

-- ---------------------------------------------------------------------------
-- Plans (platform-level)
-- ---------------------------------------------------------------------------

create table public.plans (
  id uuid primary key default gen_random_uuid(),
  key text not null unique,
  name text not null,
  limits jsonb not null default '{}'::jsonb,
  features jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- Tenants
-- ---------------------------------------------------------------------------

create type public.tenant_state as enum (
  'draft',
  'trial',
  'active',
  'past_due',
  'suspended',
  'cancelled',
  'pending_deletion',
  'deleted'
);

create table public.tenants (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text not null unique,
  state public.tenant_state not null default 'draft',
  owner_user_id uuid,
  plan_id uuid references public.plans (id),
  trial_ends_at timestamptz,
  settings jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create trigger tenants_updated_at
before update on public.tenants
for each row execute function public.set_updated_at();

-- ---------------------------------------------------------------------------
-- Users (1:1 with auth.users for Phase 0)
-- ---------------------------------------------------------------------------

create table public.users (
  id uuid primary key references auth.users (id) on delete cascade,
  name text,
  avatar_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create trigger users_updated_at
before update on public.users
for each row execute function public.set_updated_at();

alter table public.tenants
  add constraint tenants_owner_user_id_fkey
  foreign key (owner_user_id) references public.users (id);

-- ---------------------------------------------------------------------------
-- Blocks & flats
-- ---------------------------------------------------------------------------

create table public.blocks (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  name text not null,
  created_at timestamptz not null default now(),
  unique (tenant_id, name)
);

create index blocks_tenant_id_idx on public.blocks (tenant_id);

create table public.flats (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  block_id uuid references public.blocks (id) on delete set null,
  number text not null,
  floor int,
  created_at timestamptz not null default now(),
  unique (tenant_id, number)
);

create index flats_tenant_id_idx on public.flats (tenant_id);

-- ---------------------------------------------------------------------------
-- Memberships (roles belong to membership, not user)
-- ---------------------------------------------------------------------------

create type public.membership_status as enum (
  'invited',
  'active',
  'suspended',
  'left'
);

create type public.app_role as enum (
  'owner',
  'family',
  'tenant',
  'admin',
  'security',
  'staff',
  'committee'
);

create table public.memberships (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.users (id) on delete cascade,
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  flat_id uuid references public.flats (id) on delete set null,
  status public.membership_status not null default 'active',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (user_id, tenant_id, flat_id)
);

create index memberships_tenant_id_idx on public.memberships (tenant_id);
create index memberships_user_id_idx on public.memberships (user_id);

create trigger memberships_updated_at
before update on public.memberships
for each row execute function public.set_updated_at();

create table public.membership_roles (
  membership_id uuid not null references public.memberships (id) on delete cascade,
  role public.app_role not null,
  primary key (membership_id, role)
);

-- ---------------------------------------------------------------------------
-- Features & permissions (tenant-scoped)
-- ---------------------------------------------------------------------------

create table public.tenant_features (
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  feature_key text not null,
  enabled boolean not null default false,
  primary key (tenant_id, feature_key)
);

create type public.access_level as enum ('none', 'view', 'manage');

create table public.role_permissions (
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  role public.app_role not null,
  feature_key text not null,
  level public.access_level not null default 'none',
  primary key (tenant_id, role, feature_key)
);

create table public.tenant_entitlements (
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  key text not null,
  value jsonb not null default 'true'::jsonb,
  source text not null default 'plan',
  expires_at timestamptz,
  primary key (tenant_id, key)
);

-- ---------------------------------------------------------------------------
-- Labels
-- ---------------------------------------------------------------------------

create table public.label_keys (
  key text primary key,
  group_name text not null default 'general',
  default_text text not null,
  description text,
  max_length int,
  placeholders text[] not null default '{}',
  editable boolean not null default true,
  scope text not null default 'tenant'
);

create table public.label_translations (
  key text not null references public.label_keys (key) on delete cascade,
  lang text not null,
  text text not null,
  primary key (key, lang)
);

create type public.label_status as enum ('draft', 'published');

create table public.tenant_labels (
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  key text not null references public.label_keys (key) on delete cascade,
  lang text not null default 'en',
  text text not null,
  status public.label_status not null default 'published',
  updated_by uuid references public.users (id),
  updated_at timestamptz not null default now(),
  primary key (tenant_id, key, lang)
);

-- ---------------------------------------------------------------------------
-- Platform users
-- ---------------------------------------------------------------------------

create type public.platform_role as enum ('owner', 'support', 'billing', 'analyst');

create table public.platform_users (
  user_id uuid primary key references public.users (id) on delete cascade,
  role public.platform_role not null,
  created_at timestamptz not null default now()
);

create table public.platform_audit (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references public.users (id),
  tenant_id uuid references public.tenants (id),
  action text not null,
  reason text,
  at timestamptz not null default now()
);

create table public.audit_log (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  actor_id uuid references public.users (id),
  action text not null,
  target text,
  at timestamptz not null default now()
);

create index audit_log_tenant_id_idx on public.audit_log (tenant_id);

-- ---------------------------------------------------------------------------
-- Access helpers
-- ---------------------------------------------------------------------------

create or replace function public.is_platform_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.platform_users pu
    where pu.user_id = auth.uid()
  );
$$;

create or replace function public.is_tenant_member(p_tenant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.memberships m
    where m.tenant_id = p_tenant_id
      and m.user_id = auth.uid()
      and m.status = 'active'
  );
$$;

create or replace function public.member_roles(p_tenant_id uuid)
returns public.app_role[]
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(array_agg(distinct mr.role), '{}'::public.app_role[])
  from public.memberships m
  join public.membership_roles mr on mr.membership_id = m.id
  where m.tenant_id = p_tenant_id
    and m.user_id = auth.uid()
    and m.status = 'active';
$$;

-- Plan entitlement: feature allowed for this tenant's plan (default true if unset)
create or replace function public.plan_allows(p_tenant_id uuid, p_feature text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(
    (
      select case
        when te.value is not null then (te.value = 'true'::jsonb or te.value = 'true')
        when p.features ? p_feature then coalesce((p.features ->> p_feature)::boolean, false)
        else true
      end
      from public.tenants t
      left join public.plans p on p.id = t.plan_id
      left join public.tenant_entitlements te
        on te.tenant_id = t.id and te.key = p_feature
       and (te.expires_at is null or te.expires_at > now())
      where t.id = p_tenant_id
    ),
    false
  );
$$;

create or replace function public.feature_enabled(p_tenant_id uuid, p_feature text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(
    (
      select tf.enabled
      from public.tenant_features tf
      where tf.tenant_id = p_tenant_id and tf.feature_key = p_feature
    ),
    false
  );
$$;

-- Four-layer check used by RLS and RPCs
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
begin
  if public.is_platform_admin() then
    return true;
  end if;

  if not public.is_tenant_member(p_tenant_id) then
    return false;
  end if;

  if not public.plan_allows(p_tenant_id, p_feature) then
    return false;
  end if;

  if not public.feature_enabled(p_tenant_id, p_feature) then
    return false;
  end if;

  -- Hard rules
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

-- ---------------------------------------------------------------------------
-- get_my_context_v1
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
      on tl.key = lk.key and tl.tenant_id = active_tenant and tl.lang = 'en' and tl.status = 'published'
    left join public.label_translations lt
      on lt.key = lk.key and lt.lang = 'en';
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
    'labels_version', 1,
    'is_platform_admin', public.is_platform_admin(),
    'minimum_app_version', min_app
  );

  return result;
end;
$$;

revoke all on function public.get_my_context_v1(uuid) from public;
grant execute on function public.get_my_context_v1(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Auto-create public.users on auth signup
-- ---------------------------------------------------------------------------

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.users (id, name, avatar_url)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'name', new.email),
    new.raw_user_meta_data ->> 'avatar_url'
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

create trigger on_auth_user_created
after insert on auth.users
for each row execute function public.handle_new_user();

-- ---------------------------------------------------------------------------
-- RLS
-- ---------------------------------------------------------------------------

alter table public.plans enable row level security;
alter table public.tenants enable row level security;
alter table public.users enable row level security;
alter table public.blocks enable row level security;
alter table public.flats enable row level security;
alter table public.memberships enable row level security;
alter table public.membership_roles enable row level security;
alter table public.tenant_features enable row level security;
alter table public.role_permissions enable row level security;
alter table public.tenant_entitlements enable row level security;
alter table public.label_keys enable row level security;
alter table public.label_translations enable row level security;
alter table public.tenant_labels enable row level security;
alter table public.platform_users enable row level security;
alter table public.platform_audit enable row level security;
alter table public.audit_log enable row level security;

-- Plans: readable by authenticated
create policy plans_select on public.plans
  for select to authenticated
  using (true);

-- Users: self or platform
create policy users_select_self on public.users
  for select to authenticated
  using (id = auth.uid() or public.is_platform_admin());

create policy users_update_self on public.users
  for update to authenticated
  using (id = auth.uid())
  with check (id = auth.uid());

-- Tenants: members see own tenants; platform sees all
create policy tenants_select on public.tenants
  for select to authenticated
  using (public.is_tenant_member(id) or public.is_platform_admin());

create policy tenants_update_admin on public.tenants
  for update to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(id))
  )
  with check (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(id))
  );

-- Tenant-scoped tables: member of same tenant only
create policy blocks_select on public.blocks
  for select to authenticated
  using (public.is_tenant_member(tenant_id) or public.is_platform_admin());

create policy blocks_write_admin on public.blocks
  for all to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'onboarding', 'manage')
    or 'admin' = any (public.member_roles(tenant_id))
  )
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'onboarding', 'manage')
    or 'admin' = any (public.member_roles(tenant_id))
  );

create policy flats_select on public.flats
  for select to authenticated
  using (public.is_tenant_member(tenant_id) or public.is_platform_admin());

create policy flats_write_admin on public.flats
  for all to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  )
  with check (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  );

create policy memberships_select on public.memberships
  for select to authenticated
  using (
    user_id = auth.uid()
    or public.is_tenant_member(tenant_id)
    or public.is_platform_admin()
  );

create policy membership_roles_select on public.membership_roles
  for select to authenticated
  using (
    exists (
      select 1 from public.memberships m
      where m.id = membership_id
        and (
          m.user_id = auth.uid()
          or public.is_tenant_member(m.tenant_id)
          or public.is_platform_admin()
        )
    )
  );

create policy tenant_features_select on public.tenant_features
  for select to authenticated
  using (public.is_tenant_member(tenant_id) or public.is_platform_admin());

create policy role_permissions_select on public.role_permissions
  for select to authenticated
  using (public.is_tenant_member(tenant_id) or public.is_platform_admin());

create policy tenant_entitlements_select on public.tenant_entitlements
  for select to authenticated
  using (public.is_tenant_member(tenant_id) or public.is_platform_admin());

create policy label_keys_select on public.label_keys
  for select to authenticated
  using (true);

create policy label_translations_select on public.label_translations
  for select to authenticated
  using (true);

create policy tenant_labels_select on public.tenant_labels
  for select to authenticated
  using (public.is_tenant_member(tenant_id) or public.is_platform_admin());

create policy audit_log_select on public.audit_log
  for select to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  );

create policy platform_users_select on public.platform_users
  for select to authenticated
  using (user_id = auth.uid() or public.is_platform_admin());

create policy platform_audit_select on public.platform_audit
  for select to authenticated
  using (public.is_platform_admin());

-- Data API grants (Supabase no longer auto-exposes public tables)
grant usage on schema public to authenticated, anon;
grant select on public.plans, public.label_keys, public.label_translations to authenticated, anon;
grant select, update on public.users to authenticated;
grant select, insert, update on public.tenants to authenticated;
grant select, insert, update, delete on public.blocks, public.flats to authenticated;
grant select, insert, update on public.memberships to authenticated;
grant select, insert, delete on public.membership_roles to authenticated;
grant select on public.tenant_features, public.role_permissions, public.tenant_entitlements, public.tenant_labels to authenticated;
grant select on public.audit_log, public.platform_users, public.platform_audit to authenticated;
grant execute on function public.is_platform_admin() to authenticated;
grant execute on function public.is_tenant_member(uuid) to authenticated;
grant execute on function public.member_roles(uuid) to authenticated;
grant execute on function public.plan_allows(uuid, text) to authenticated;
grant execute on function public.feature_enabled(uuid, text) to authenticated;
