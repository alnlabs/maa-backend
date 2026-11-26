-- Visitor realtime (approval trigger) + device token registry for later FCM/web push

-- Realtime needs FULL replica identity so UPDATE payloads include old/new for filters
alter table public.visitors replica identity full;

do $$
begin
  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'visitors'
  ) then
    alter publication supabase_realtime add table public.visitors;
  end if;
end;
$$;

create table if not exists public.notification_devices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.users (id) on delete cascade,
  tenant_id uuid references public.tenants (id) on delete cascade,
  platform text not null check (platform in ('web', 'ios', 'android')),
  token text not null,
  user_agent text,
  last_seen_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  constraint notification_devices_token_len check (char_length(token) between 8 and 2048)
);

create unique index if not exists notification_devices_platform_token_uidx
  on public.notification_devices (platform, token);

create index if not exists notification_devices_user_idx
  on public.notification_devices (user_id);

create index if not exists notification_devices_tenant_idx
  on public.notification_devices (tenant_id)
  where tenant_id is not null;

alter table public.notification_devices enable row level security;

create policy notification_devices_select on public.notification_devices
  for select to authenticated
  using (user_id = auth.uid() or public.is_platform_admin());

create policy notification_devices_insert on public.notification_devices
  for insert to authenticated
  with check (user_id = auth.uid());

create policy notification_devices_update on public.notification_devices
  for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid());

create policy notification_devices_delete on public.notification_devices
  for delete to authenticated
  using (user_id = auth.uid() or public.is_platform_admin());

grant select, insert, update, delete on public.notification_devices to authenticated;

create or replace function public.register_notification_device_v1(
  p_platform text,
  p_token text,
  p_tenant_id uuid default null,
  p_user_agent text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  plat text := lower(trim(coalesce(p_platform, '')));
  tok text := nullif(trim(coalesce(p_token, '')), '');
  row_id uuid;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if plat not in ('web', 'ios', 'android') then
    raise exception 'invalid platform' using errcode = '22023';
  end if;

  if tok is null or char_length(tok) < 8 then
    raise exception 'token is required' using errcode = '22023';
  end if;

  if p_tenant_id is not null
     and not public.is_tenant_member(p_tenant_id)
     and not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  insert into public.users (id)
  values (uid)
  on conflict (id) do nothing;

  insert into public.notification_devices (user_id, tenant_id, platform, token, user_agent, last_seen_at)
  values (uid, p_tenant_id, plat, tok, nullif(trim(coalesce(p_user_agent, '')), ''), now())
  on conflict (platform, token) do update
  set user_id = excluded.user_id,
      tenant_id = coalesce(excluded.tenant_id, public.notification_devices.tenant_id),
      user_agent = coalesce(excluded.user_agent, public.notification_devices.user_agent),
      last_seen_at = now()
  returning id into row_id;

  return jsonb_build_object('id', row_id, 'platform', plat);
end;
$$;

revoke all on function public.register_notification_device_v1(text, text, uuid, text) from public;
grant execute on function public.register_notification_device_v1(text, text, uuid, text) to authenticated;

create or replace function public.unregister_notification_device_v1(
  p_platform text,
  p_token text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  plat text := lower(trim(coalesce(p_platform, '')));
  tok text := nullif(trim(coalesce(p_token, '')), '');
  deleted int;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  delete from public.notification_devices
  where user_id = uid
    and platform = plat
    and token = tok;

  get diagnostics deleted = row_count;
  return jsonb_build_object('ok', true, 'deleted', deleted);
end;
$$;

revoke all on function public.unregister_notification_device_v1(text, text) from public;
grant execute on function public.unregister_notification_device_v1(text, text) to authenticated;
