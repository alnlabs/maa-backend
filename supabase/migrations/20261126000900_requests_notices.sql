-- Phase 2: requests + notices (+ safety-critical can_use exception)

-- ---------------------------------------------------------------------------
-- Safety-critical: gate + notices keep working in past_due / suspended
-- ---------------------------------------------------------------------------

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
  safety_critical boolean := p_feature in ('gate', 'notices');
begin
  if public.is_platform_admin() then
    return true;
  end if;

  if not public.is_tenant_member(p_tenant_id) then
    return false;
  end if;

  select state into tstate from public.tenants where id = p_tenant_id;

  if not safety_critical or tstate not in ('past_due', 'suspended') then
    if not public.plan_allows(p_tenant_id, p_feature) then
      return false;
    end if;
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

-- ---------------------------------------------------------------------------
-- Requests
-- ---------------------------------------------------------------------------

create type public.request_status as enum (
  'open',
  'in_progress',
  'resolved',
  'closed'
);

create table public.requests (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  flat_id uuid references public.flats (id) on delete set null,
  created_by uuid not null references public.users (id) on delete restrict,
  category text not null default 'general',
  title text not null,
  status public.request_status not null default 'open',
  assigned_to uuid references public.users (id) on delete set null,
  version int not null default 1,
  idempotency_key text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint requests_title_len check (char_length(trim(title)) between 1 and 120),
  constraint requests_category_len check (char_length(trim(category)) between 1 and 40)
);

create unique index requests_tenant_idempotency_uidx
  on public.requests (tenant_id, idempotency_key)
  where idempotency_key is not null;

create index requests_tenant_status_idx on public.requests (tenant_id, status);
create index requests_tenant_flat_idx on public.requests (tenant_id, flat_id);
create index requests_assigned_idx on public.requests (tenant_id, assigned_to);

create trigger requests_updated_at
before update on public.requests
for each row execute function public.set_updated_at();

create table public.request_messages (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  request_id uuid not null references public.requests (id) on delete cascade,
  author_id uuid not null references public.users (id) on delete restrict,
  body text not null,
  created_at timestamptz not null default now(),
  constraint request_messages_body_len check (char_length(trim(body)) between 1 and 2000)
);

create index request_messages_request_idx on public.request_messages (tenant_id, request_id, created_at);

alter table public.requests enable row level security;
alter table public.request_messages enable row level security;

create policy requests_select on public.requests
  for select to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'requests', 'view')
  );

create policy requests_insert on public.requests
  for insert to authenticated
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'requests', 'manage')
  );

create policy requests_update on public.requests
  for update to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'requests', 'manage')
  )
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'requests', 'manage')
  );

create policy request_messages_select on public.request_messages
  for select to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'requests', 'view')
  );

create policy request_messages_insert on public.request_messages
  for insert to authenticated
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'requests', 'manage')
  );

grant select, insert, update on public.requests to authenticated;
grant select, insert on public.request_messages to authenticated;

create or replace function public._request_row(r public.requests)
returns jsonb
language sql
stable
set search_path = public
as $$
  select jsonb_build_object(
    'id', r.id,
    'tenant_id', r.tenant_id,
    'flat_id', r.flat_id,
    'flat_number', (select f.number from public.flats f where f.id = r.flat_id),
    'created_by', r.created_by,
    'category', r.category,
    'title', r.title,
    'status', r.status,
    'assigned_to', r.assigned_to,
    'version', r.version,
    'created_at', r.created_at,
    'updated_at', r.updated_at
  );
$$;

create or replace function public.create_request_v1(
  p_tenant_id uuid,
  p_title text,
  p_category text default 'general',
  p_body text default null,
  p_flat_id uuid default null,
  p_idempotency_key text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  r public.requests;
  key text := nullif(trim(coalesce(p_idempotency_key, '')), '');
  flat uuid := p_flat_id;
  first_msg text := nullif(trim(coalesce(p_body, '')), '');
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'requests', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if key is not null then
    select * into r from public.requests
    where tenant_id = p_tenant_id and idempotency_key = key;
    if found then
      return public._request_row(r);
    end if;
  end if;

  if flat is null then
    select m.flat_id into flat
    from public.memberships m
    where m.tenant_id = p_tenant_id
      and m.user_id = uid
      and m.status = 'active'
      and m.flat_id is not null
    limit 1;
  elsif not public.can_act_on_flat(p_tenant_id, flat)
        and not ('staff' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed for this flat' using errcode = '42501';
  end if;

  if nullif(trim(p_title), '') is null then
    raise exception 'title is required' using errcode = '22023';
  end if;

  insert into public.requests (
    tenant_id, flat_id, created_by, category, title, idempotency_key
  )
  values (
    p_tenant_id, flat, uid,
    coalesce(nullif(trim(p_category), ''), 'general'),
    trim(p_title), key
  )
  returning * into r;

  if first_msg is not null then
    insert into public.request_messages (tenant_id, request_id, author_id, body)
    values (p_tenant_id, r.id, uid, first_msg);
  end if;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'create_request', r.id::text);

  return public._request_row(r);
end;
$$;

revoke all on function public.create_request_v1(uuid, text, text, text, uuid, text) from public;
grant execute on function public.create_request_v1(uuid, text, text, text, uuid, text) to authenticated;

create or replace function public.list_requests_v1(
  p_tenant_id uuid,
  p_status public.request_status default null,
  p_limit int default 50
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  lim int := greatest(1, least(coalesce(p_limit, 50), 100));
  roles public.app_role[];
  see_all boolean;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'requests', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  roles := public.member_roles(p_tenant_id);
  see_all := public.is_platform_admin()
    or 'admin' = any (roles)
    or 'staff' = any (roles);

  return coalesce(
    (
      select jsonb_agg(public._request_row(x) order by x.updated_at desc)
      from (
        select r.*
        from public.requests r
        where r.tenant_id = p_tenant_id
          and (p_status is null or r.status = p_status)
          and (
            see_all
            or r.created_by = uid
            or r.flat_id in (
              select m.flat_id from public.memberships m
              where m.tenant_id = p_tenant_id
                and m.user_id = uid
                and m.status = 'active'
                and m.flat_id is not null
            )
          )
        order by r.updated_at desc
        limit lim
      ) x
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_requests_v1(uuid, public.request_status, int) from public;
grant execute on function public.list_requests_v1(uuid, public.request_status, int) to authenticated;

create or replace function public.get_request_v1(
  p_tenant_id uuid,
  p_request_id uuid
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  r public.requests;
  roles public.app_role[];
  see_all boolean;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'requests', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into r from public.requests
  where id = p_request_id and tenant_id = p_tenant_id;

  if not found then
    raise exception 'request not found' using errcode = 'P0002';
  end if;

  roles := public.member_roles(p_tenant_id);
  see_all := public.is_platform_admin()
    or 'admin' = any (roles)
    or 'staff' = any (roles);

  if not see_all
     and r.created_by <> uid
     and not public.can_act_on_flat(p_tenant_id, r.flat_id) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  return jsonb_build_object(
    'request', public._request_row(r),
    'messages', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'id', m.id,
            'author_id', m.author_id,
            'body', m.body,
            'created_at', m.created_at
          )
          order by m.created_at
        )
        from public.request_messages m
        where m.tenant_id = p_tenant_id and m.request_id = r.id
      ),
      '[]'::jsonb
    )
  );
end;
$$;

revoke all on function public.get_request_v1(uuid, uuid) from public;
grant execute on function public.get_request_v1(uuid, uuid) to authenticated;

create or replace function public.add_request_message_v1(
  p_tenant_id uuid,
  p_request_id uuid,
  p_body text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  r public.requests;
  mid uuid;
  roles public.app_role[];
  see_all boolean;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'requests', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into r from public.requests
  where id = p_request_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'request not found' using errcode = 'P0002';
  end if;

  roles := public.member_roles(p_tenant_id);
  see_all := public.is_platform_admin()
    or 'admin' = any (roles)
    or 'staff' = any (roles);

  if not see_all
     and r.created_by <> uid
     and not public.can_act_on_flat(p_tenant_id, r.flat_id) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if nullif(trim(p_body), '') is null then
    raise exception 'message is required' using errcode = '22023';
  end if;

  if r.status = 'closed' then
    raise exception 'request is closed' using errcode = '22023';
  end if;

  insert into public.request_messages (tenant_id, request_id, author_id, body)
  values (p_tenant_id, r.id, uid, trim(p_body))
  returning id into mid;

  update public.requests
  set version = version + 1,
      updated_at = now()
  where id = r.id;

  return jsonb_build_object('message_id', mid, 'request_id', r.id);
end;
$$;

revoke all on function public.add_request_message_v1(uuid, uuid, text) from public;
grant execute on function public.add_request_message_v1(uuid, uuid, text) to authenticated;

create or replace function public.set_request_status_v1(
  p_tenant_id uuid,
  p_request_id uuid,
  p_status public.request_status,
  p_version int
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  r public.requests;
  roles public.app_role[];
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'requests', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  roles := public.member_roles(p_tenant_id);
  if not (
    public.is_platform_admin()
    or 'admin' = any (roles)
    or 'staff' = any (roles)
  ) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into r from public.requests
  where id = p_request_id and tenant_id = p_tenant_id
  for update;

  if not found then
    raise exception 'request not found' using errcode = 'P0002';
  end if;

  if r.version <> p_version then
    raise exception 'version conflict' using errcode = '40001';
  end if;

  update public.requests
  set status = p_status,
      version = version + 1,
      assigned_to = coalesce(assigned_to, uid)
  where id = r.id
  returning * into r;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'set_request_status', r.id::text || ':' || p_status::text);

  return public._request_row(r);
end;
$$;

revoke all on function public.set_request_status_v1(uuid, uuid, public.request_status, int) from public;
grant execute on function public.set_request_status_v1(uuid, uuid, public.request_status, int) to authenticated;

-- ---------------------------------------------------------------------------
-- Notices
-- ---------------------------------------------------------------------------

create table public.notices (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  title text not null,
  body text not null,
  pinned boolean not null default false,
  created_by uuid not null references public.users (id) on delete restrict,
  version int not null default 1,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint notices_title_len check (char_length(trim(title)) between 1 and 160),
  constraint notices_body_len check (char_length(trim(body)) between 1 and 8000)
);

create index notices_tenant_created_idx on public.notices (tenant_id, pinned desc, created_at desc);

create trigger notices_updated_at
before update on public.notices
for each row execute function public.set_updated_at();

create table public.notice_reads (
  notice_id uuid not null references public.notices (id) on delete cascade,
  user_id uuid not null references public.users (id) on delete cascade,
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  read_at timestamptz not null default now(),
  primary key (notice_id, user_id)
);

create index notice_reads_tenant_user_idx on public.notice_reads (tenant_id, user_id);

alter table public.notices enable row level security;
alter table public.notice_reads enable row level security;

create policy notices_select on public.notices
  for select to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'notices', 'view')
  );

create policy notices_insert on public.notices
  for insert to authenticated
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'notices', 'manage')
  );

create policy notices_update on public.notices
  for update to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'notices', 'manage')
  )
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'notices', 'manage')
  );

create policy notice_reads_select on public.notice_reads
  for select to authenticated
  using (
    user_id = auth.uid()
    or public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  );

create policy notice_reads_insert on public.notice_reads
  for insert to authenticated
  with check (
    user_id = auth.uid()
    and public.can_use(tenant_id, 'notices', 'view')
  );

grant select, insert, update on public.notices to authenticated;
grant select, insert on public.notice_reads to authenticated;

create or replace function public.create_notice_v1(
  p_tenant_id uuid,
  p_title text,
  p_body text,
  p_pinned boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  n public.notices;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'notices', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if nullif(trim(p_title), '') is null or nullif(trim(p_body), '') is null then
    raise exception 'title and body are required' using errcode = '22023';
  end if;

  insert into public.notices (tenant_id, title, body, pinned, created_by)
  values (p_tenant_id, trim(p_title), trim(p_body), coalesce(p_pinned, false), uid)
  returning * into n;

  update public.tenants
  set settings = jsonb_set(
    coalesce(settings, '{}'::jsonb),
    array['checklist', 'first_notice'],
    'true'::jsonb,
    true
  )
  where id = p_tenant_id;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'create_notice', n.id::text);

  return jsonb_build_object(
    'id', n.id,
    'tenant_id', n.tenant_id,
    'title', n.title,
    'body', n.body,
    'pinned', n.pinned,
    'created_by', n.created_by,
    'version', n.version,
    'created_at', n.created_at,
    'read', false
  );
end;
$$;

revoke all on function public.create_notice_v1(uuid, text, text, boolean) from public;
grant execute on function public.create_notice_v1(uuid, text, text, boolean) to authenticated;

create or replace function public.list_notices_v1(
  p_tenant_id uuid,
  p_limit int default 50
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  lim int := greatest(1, least(coalesce(p_limit, 50), 100));
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'notices', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  return coalesce(
    (
      select jsonb_agg(
        jsonb_build_object(
          'id', n.id,
          'tenant_id', n.tenant_id,
          'title', n.title,
          'body', n.body,
          'pinned', n.pinned,
          'created_by', n.created_by,
          'version', n.version,
          'created_at', n.created_at,
          'read', exists (
            select 1 from public.notice_reads nr
            where nr.notice_id = n.id and nr.user_id = uid
          )
        )
        order by n.pinned desc, n.created_at desc
      )
      from (
        select *
        from public.notices
        where tenant_id = p_tenant_id
        order by pinned desc, created_at desc
        limit lim
      ) n
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_notices_v1(uuid, int) from public;
grant execute on function public.list_notices_v1(uuid, int) to authenticated;

create or replace function public.mark_notice_read_v1(
  p_tenant_id uuid,
  p_notice_id uuid
)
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

  if not public.can_use(p_tenant_id, 'notices', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if not exists (
    select 1 from public.notices n
    where n.id = p_notice_id and n.tenant_id = p_tenant_id
  ) then
    raise exception 'notice not found' using errcode = 'P0002';
  end if;

  insert into public.notice_reads (notice_id, user_id, tenant_id)
  values (p_notice_id, uid, p_tenant_id)
  on conflict (notice_id, user_id) do nothing;

  return jsonb_build_object('notice_id', p_notice_id, 'read', true);
end;
$$;

revoke all on function public.mark_notice_read_v1(uuid, uuid) from public;
grant execute on function public.mark_notice_read_v1(uuid, uuid) to authenticated;
