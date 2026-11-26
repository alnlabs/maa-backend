-- Wordings editor RPCs + manage task-board summary + receipt helper

create table if not exists public.label_history (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  key text not null references public.label_keys (key) on delete cascade,
  lang text not null default 'en',
  old_text text,
  new_text text not null,
  changed_by uuid references public.users (id) on delete set null,
  at timestamptz not null default now()
);

create index if not exists label_history_tenant_key_idx
  on public.label_history (tenant_id, key, at desc);

alter table public.label_history enable row level security;

create policy label_history_select on public.label_history
  for select to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  );

grant select on public.label_history to authenticated;

-- Allow admins to write overrides (RPCs are the preferred path)
create policy tenant_labels_upsert on public.tenant_labels
  for all to authenticated
  using (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  )
  with check (
    public.is_platform_admin()
    or 'admin' = any (public.member_roles(tenant_id))
  );

grant insert, update, delete on public.tenant_labels to authenticated;

create or replace function public.list_wordings_v1(
  p_tenant_id uuid,
  p_lang text default 'en'
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  lang text := coalesce(nullif(trim(p_lang), ''), 'en');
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
          'key', lk.key,
          'group_name', lk.group_name,
          'description', lk.description,
          'default_text', lk.default_text,
          'current_text', coalesce(tl.text, lk.default_text),
          'is_override', tl.text is not null,
          'status', tl.status,
          'editable', lk.editable,
          'max_length', lk.max_length,
          'updated_at', tl.updated_at
        )
        order by lk.group_name, lk.key
      )
      from public.label_keys lk
      left join public.tenant_labels tl
        on tl.key = lk.key
       and tl.tenant_id = p_tenant_id
       and tl.lang = lang
      where lk.editable = true
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_wordings_v1(uuid, text) from public;
grant execute on function public.list_wordings_v1(uuid, text) to authenticated;

create or replace function public.set_wording_v1(
  p_tenant_id uuid,
  p_key text,
  p_text text,
  p_lang text default 'en'
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  lang text := coalesce(nullif(trim(p_lang), ''), 'en');
  body text := trim(coalesce(p_text, ''));
  lk public.label_keys;
  old_text text;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into lk from public.label_keys where key = p_key;
  if not found then
    raise exception 'unknown label key' using errcode = 'P0002';
  end if;

  if not lk.editable then
    raise exception 'label is not editable' using errcode = '22023';
  end if;

  if body = '' then
    raise exception 'text is required' using errcode = '22023';
  end if;

  if lk.max_length is not null and char_length(body) > lk.max_length then
    raise exception 'text exceeds max length' using errcode = '22023';
  end if;

  select tl.text into old_text
  from public.tenant_labels tl
  where tl.tenant_id = p_tenant_id and tl.key = p_key and tl.lang = lang;

  insert into public.tenant_labels (tenant_id, key, lang, text, status, updated_by, updated_at)
  values (p_tenant_id, p_key, lang, body, 'published', uid, now())
  on conflict (tenant_id, key, lang) do update
  set text = excluded.text,
      status = 'published',
      updated_by = uid,
      updated_at = now();

  insert into public.label_history (tenant_id, key, lang, old_text, new_text, changed_by)
  values (p_tenant_id, p_key, lang, coalesce(old_text, lk.default_text), body, uid);

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'set_wording', p_key);

  return jsonb_build_object('key', p_key, 'text', body, 'lang', lang);
end;
$$;

revoke all on function public.set_wording_v1(uuid, text, text, text) from public;
grant execute on function public.set_wording_v1(uuid, text, text, text) to authenticated;

create or replace function public.reset_wording_v1(
  p_tenant_id uuid,
  p_key text,
  p_lang text default 'en'
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  lang text := coalesce(nullif(trim(p_lang), ''), 'en');
  old_text text;
  default_text text;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select default_text into default_text from public.label_keys where key = p_key;
  if default_text is null then
    raise exception 'unknown label key' using errcode = 'P0002';
  end if;

  select text into old_text
  from public.tenant_labels
  where tenant_id = p_tenant_id and key = p_key and lang = lang;

  delete from public.tenant_labels
  where tenant_id = p_tenant_id and key = p_key and lang = lang;

  if old_text is not null then
    insert into public.label_history (tenant_id, key, lang, old_text, new_text, changed_by)
    values (p_tenant_id, p_key, lang, old_text, default_text, uid);
  end if;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'reset_wording', p_key);

  return jsonb_build_object('key', p_key, 'text', default_text, 'reset', true);
end;
$$;

revoke all on function public.reset_wording_v1(uuid, text, text) from public;
grant execute on function public.reset_wording_v1(uuid, text, text) to authenticated;

-- Manage task board counts
create or replace function public.get_manage_summary_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  pending_joins int := 0;
  open_requests int := 0;
  waiting_visitors int := 0;
  unpaid_flats int := 0;
  unpaid_paise bigint := 0;
  unread_notices int := 0;
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select count(*)::int into pending_joins
  from public.invites i
  where i.tenant_id = p_tenant_id
    and i.used_at is null
    and i.expires_at > now();

  select count(*)::int into open_requests
  from public.requests r
  where r.tenant_id = p_tenant_id
    and r.status in ('open', 'in_progress');

  select count(*)::int into waiting_visitors
  from public.visitors v
  where v.tenant_id = p_tenant_id
    and v.status = 'pending';

  select count(*)::int, coalesce(sum(b.balance_paise), 0)
  into unpaid_flats, unpaid_paise
  from public.flat_dues_balances b
  where b.tenant_id = p_tenant_id
    and b.balance_paise > 0;

  select count(*)::int into unread_notices
  from public.notices n
  where n.tenant_id = p_tenant_id
    and n.created_at > now() - interval '7 days';

  return jsonb_build_object(
    'pending_joins', pending_joins,
    'open_requests', open_requests,
    'waiting_visitors', waiting_visitors,
    'unpaid_flats', unpaid_flats,
    'unpaid_dues_paise', unpaid_paise,
    'recent_notices', unread_notices
  );
end;
$$;

revoke all on function public.get_manage_summary_v1(uuid) from public;
grant execute on function public.get_manage_summary_v1(uuid) to authenticated;

-- Single ledger receipt payload
create or replace function public.get_dues_receipt_v1(
  p_tenant_id uuid,
  p_entry_id uuid
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  e public.ledger_entries;
  manage boolean;
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'dues', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into e from public.ledger_entries
  where id = p_entry_id and tenant_id = p_tenant_id;

  if not found then
    raise exception 'entry not found' using errcode = 'P0002';
  end if;

  manage := public.can_use(p_tenant_id, 'dues', 'manage');
  if not manage and not public.can_act_on_flat(p_tenant_id, e.flat_id) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  return jsonb_build_object(
    'id', e.id,
    'tenant_id', e.tenant_id,
    'tenant_name', (select name from public.tenants where id = p_tenant_id),
    'flat_id', e.flat_id,
    'flat_number', (select number from public.flats where id = e.flat_id),
    'entry_type', e.entry_type,
    'amount_paise', e.amount_paise,
    'ref', e.ref,
    'note', e.note,
    'created_at', e.created_at,
    'created_by', e.created_by,
    'reverses_id', e.reverses_id,
    'balance_paise', coalesce(
      (select b.balance_paise from public.flat_dues_balances b
       where b.tenant_id = p_tenant_id and b.flat_id = e.flat_id),
      0
    )
  );
end;
$$;

revoke all on function public.get_dues_receipt_v1(uuid, uuid) from public;
grant execute on function public.get_dues_receipt_v1(uuid, uuid) to authenticated;
