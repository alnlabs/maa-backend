-- Phase 3 start: dues ledger (paise), balances, record payment / charge

create type public.ledger_entry_type as enum (
  'charge',
  'payment',
  'adjustment',
  'reversal'
);

-- Append-only ledger. No update/delete policies.
create table public.ledger_entries (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  flat_id uuid not null references public.flats (id) on delete restrict,
  entry_type public.ledger_entry_type not null,
  -- Signed paise: charge/adjustment increase what is owed (+); payment/reversal of charge decrease (-)
  amount_paise bigint not null,
  ref text,
  note text,
  created_by uuid references public.users (id) on delete set null,
  reverses_id uuid references public.ledger_entries (id) on delete restrict,
  idempotency_key text,
  created_at timestamptz not null default now(),
  constraint ledger_amount_nonzero check (amount_paise <> 0),
  constraint ledger_ref_len check (ref is null or char_length(ref) <= 80),
  constraint ledger_note_len check (note is null or char_length(note) <= 500),
  constraint ledger_reversal_needs_target check (
    (entry_type = 'reversal' and reverses_id is not null)
    or (entry_type <> 'reversal')
  )
);

create unique index ledger_tenant_idempotency_uidx
  on public.ledger_entries (tenant_id, idempotency_key)
  where idempotency_key is not null;

create index ledger_tenant_flat_idx on public.ledger_entries (tenant_id, flat_id, created_at desc);
create index ledger_tenant_created_idx on public.ledger_entries (tenant_id, created_at desc);

-- Maintained balance per flat (owed = sum of signed amounts)
create table public.flat_dues_balances (
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  flat_id uuid not null references public.flats (id) on delete cascade,
  balance_paise bigint not null default 0,
  updated_at timestamptz not null default now(),
  primary key (tenant_id, flat_id)
);

create index flat_dues_balances_owed_idx
  on public.flat_dues_balances (tenant_id, balance_paise desc)
  where balance_paise > 0;

create or replace function public.apply_ledger_balance()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.flat_dues_balances (tenant_id, flat_id, balance_paise, updated_at)
  values (new.tenant_id, new.flat_id, new.amount_paise, now())
  on conflict (tenant_id, flat_id) do update
  set balance_paise = public.flat_dues_balances.balance_paise + excluded.balance_paise,
      updated_at = now();
  return new;
end;
$$;

create trigger ledger_entries_apply_balance
after insert on public.ledger_entries
for each row execute function public.apply_ledger_balance();

alter table public.ledger_entries enable row level security;
alter table public.flat_dues_balances enable row level security;

-- No update/delete on ledger_entries
create policy ledger_select on public.ledger_entries
  for select to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'dues', 'manage')
    or (
      public.can_use(tenant_id, 'dues', 'view')
      and public.can_act_on_flat(tenant_id, flat_id)
    )
  );

create policy ledger_insert on public.ledger_entries
  for insert to authenticated
  with check (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'dues', 'manage')
  );

create policy balances_select on public.flat_dues_balances
  for select to authenticated
  using (
    public.is_platform_admin()
    or public.can_use(tenant_id, 'dues', 'manage')
    or (
      public.can_use(tenant_id, 'dues', 'view')
      and public.can_act_on_flat(tenant_id, flat_id)
    )
  );

grant select, insert on public.ledger_entries to authenticated;
grant select on public.flat_dues_balances to authenticated;

create or replace function public._ledger_row(e public.ledger_entries)
returns jsonb
language sql
stable
set search_path = public
as $$
  select jsonb_build_object(
    'id', e.id,
    'tenant_id', e.tenant_id,
    'flat_id', e.flat_id,
    'flat_number', (select f.number from public.flats f where f.id = e.flat_id),
    'entry_type', e.entry_type,
    'amount_paise', e.amount_paise,
    'ref', e.ref,
    'note', e.note,
    'created_by', e.created_by,
    'reverses_id', e.reverses_id,
    'created_at', e.created_at
  );
$$;

-- Post a charge (what the flat owes). amount_paise must be positive.
create or replace function public.post_dues_charge_v1(
  p_tenant_id uuid,
  p_flat_id uuid,
  p_amount_paise bigint,
  p_ref text default null,
  p_note text default null,
  p_idempotency_key text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  e public.ledger_entries;
  key text := nullif(trim(coalesce(p_idempotency_key, '')), '');
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'dues', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_amount_paise is null or p_amount_paise <= 0 then
    raise exception 'charge amount must be positive paise' using errcode = '22023';
  end if;

  if not exists (
    select 1 from public.flats f where f.id = p_flat_id and f.tenant_id = p_tenant_id
  ) then
    raise exception 'flat not found' using errcode = 'P0002';
  end if;

  if key is not null then
    select * into e from public.ledger_entries
    where tenant_id = p_tenant_id and idempotency_key = key;
    if found then
      return public._ledger_row(e);
    end if;
  end if;

  insert into public.ledger_entries (
    tenant_id, flat_id, entry_type, amount_paise, ref, note, created_by, idempotency_key
  )
  values (
    p_tenant_id, p_flat_id, 'charge', p_amount_paise,
    nullif(trim(coalesce(p_ref, '')), ''),
    nullif(trim(coalesce(p_note, '')), ''),
    uid, key
  )
  returning * into e;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'post_dues_charge', e.id::text);

  return public._ledger_row(e);
end;
$$;

revoke all on function public.post_dues_charge_v1(uuid, uuid, bigint, text, text, text) from public;
grant execute on function public.post_dues_charge_v1(uuid, uuid, bigint, text, text, text) to authenticated;

-- Record a payment (reduces what is owed). amount_paise must be positive; stored negative.
create or replace function public.record_dues_payment_v1(
  p_tenant_id uuid,
  p_flat_id uuid,
  p_amount_paise bigint,
  p_ref text default null,
  p_note text default null,
  p_idempotency_key text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  e public.ledger_entries;
  key text := nullif(trim(coalesce(p_idempotency_key, '')), '');
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'dues', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if p_amount_paise is null or p_amount_paise <= 0 then
    raise exception 'payment amount must be positive paise' using errcode = '22023';
  end if;

  if not exists (
    select 1 from public.flats f where f.id = p_flat_id and f.tenant_id = p_tenant_id
  ) then
    raise exception 'flat not found' using errcode = 'P0002';
  end if;

  if key is not null then
    select * into e from public.ledger_entries
    where tenant_id = p_tenant_id and idempotency_key = key;
    if found then
      return public._ledger_row(e);
    end if;
  end if;

  insert into public.ledger_entries (
    tenant_id, flat_id, entry_type, amount_paise, ref, note, created_by, idempotency_key
  )
  values (
    p_tenant_id, p_flat_id, 'payment', -p_amount_paise,
    nullif(trim(coalesce(p_ref, '')), ''),
    nullif(trim(coalesce(p_note, '')), ''),
    uid, key
  )
  returning * into e;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'record_dues_payment', e.id::text);

  return public._ledger_row(e);
end;
$$;

revoke all on function public.record_dues_payment_v1(uuid, uuid, bigint, text, text, text) from public;
grant execute on function public.record_dues_payment_v1(uuid, uuid, bigint, text, text, text) to authenticated;

-- Reverse an entry with a compensating row (never mutate the original)
create or replace function public.reverse_dues_entry_v1(
  p_tenant_id uuid,
  p_entry_id uuid,
  p_note text default null,
  p_idempotency_key text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  original public.ledger_entries;
  e public.ledger_entries;
  key text := nullif(trim(coalesce(p_idempotency_key, '')), '');
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'dues', 'manage') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  if key is not null then
    select * into e from public.ledger_entries
    where tenant_id = p_tenant_id and idempotency_key = key;
    if found then
      return public._ledger_row(e);
    end if;
  end if;

  select * into original from public.ledger_entries
  where id = p_entry_id and tenant_id = p_tenant_id;

  if not found then
    raise exception 'entry not found' using errcode = 'P0002';
  end if;

  if original.entry_type = 'reversal' then
    raise exception 'cannot reverse a reversal' using errcode = '22023';
  end if;

  if exists (
    select 1 from public.ledger_entries r
    where r.tenant_id = p_tenant_id and r.reverses_id = original.id
  ) then
    raise exception 'entry already reversed' using errcode = '23505';
  end if;

  insert into public.ledger_entries (
    tenant_id, flat_id, entry_type, amount_paise, ref, note, created_by, reverses_id, idempotency_key
  )
  values (
    p_tenant_id, original.flat_id, 'reversal', -original.amount_paise,
    original.ref,
    coalesce(nullif(trim(coalesce(p_note, '')), ''), 'Reversal'),
    uid, original.id, key
  )
  returning * into e;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'reverse_dues_entry', e.id::text);

  return public._ledger_row(e);
end;
$$;

revoke all on function public.reverse_dues_entry_v1(uuid, uuid, text, text) from public;
grant execute on function public.reverse_dues_entry_v1(uuid, uuid, text, text) to authenticated;

create or replace function public.list_dues_ledger_v1(
  p_tenant_id uuid,
  p_flat_id uuid default null,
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
  manage boolean;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'dues', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  manage := public.can_use(p_tenant_id, 'dues', 'manage');

  if p_flat_id is not null and not manage and not public.can_act_on_flat(p_tenant_id, p_flat_id) then
    raise exception 'not allowed for this flat' using errcode = '42501';
  end if;

  return coalesce(
    (
      select jsonb_agg(public._ledger_row(x) order by x.created_at desc)
      from (
        select e.*
        from public.ledger_entries e
        where e.tenant_id = p_tenant_id
          and (
            case
              when p_flat_id is not null then e.flat_id = p_flat_id
              when manage then true
              else e.flat_id in (
                select m.flat_id from public.memberships m
                where m.tenant_id = p_tenant_id
                  and m.user_id = uid
                  and m.status = 'active'
                  and m.flat_id is not null
              )
            end
          )
        order by e.created_at desc
        limit lim
      ) x
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_dues_ledger_v1(uuid, uuid, int) from public;
grant execute on function public.list_dues_ledger_v1(uuid, uuid, int) to authenticated;

create or replace function public.get_dues_summary_v1(
  p_tenant_id uuid,
  p_flat_id uuid default null
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  manage boolean;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'dues', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  manage := public.can_use(p_tenant_id, 'dues', 'manage');

  if p_flat_id is not null then
    if not manage and not public.can_act_on_flat(p_tenant_id, p_flat_id) then
      raise exception 'not allowed for this flat' using errcode = '42501';
    end if;

    return jsonb_build_object(
      'flat_id', p_flat_id,
      'flat_number', (select f.number from public.flats f where f.id = p_flat_id),
      'balance_paise', coalesce(
        (select b.balance_paise from public.flat_dues_balances b
         where b.tenant_id = p_tenant_id and b.flat_id = p_flat_id),
        0
      ),
      'flats', '[]'::jsonb
    );
  end if;

  if manage then
    return jsonb_build_object(
      'flat_id', null,
      'balance_paise', coalesce(
        (select sum(b.balance_paise) from public.flat_dues_balances b where b.tenant_id = p_tenant_id),
        0
      ),
      'flats', coalesce(
        (
          select jsonb_agg(
            jsonb_build_object(
              'flat_id', f.id,
              'flat_number', f.number,
              'balance_paise', coalesce(b.balance_paise, 0)
            )
            order by f.number
          )
          from public.flats f
          left join public.flat_dues_balances b
            on b.tenant_id = f.tenant_id and b.flat_id = f.id
          where f.tenant_id = p_tenant_id
        ),
        '[]'::jsonb
      )
    );
  end if;

  -- Resident: own flats only
  return jsonb_build_object(
    'flat_id', null,
    'balance_paise', coalesce(
      (
        select sum(coalesce(b.balance_paise, 0))
        from public.memberships m
        left join public.flat_dues_balances b
          on b.tenant_id = m.tenant_id and b.flat_id = m.flat_id
        where m.tenant_id = p_tenant_id
          and m.user_id = uid
          and m.status = 'active'
          and m.flat_id is not null
      ),
      0
    ),
    'flats', coalesce(
      (
        select jsonb_agg(
          jsonb_build_object(
            'flat_id', m.flat_id,
            'flat_number', f.number,
            'balance_paise', coalesce(b.balance_paise, 0)
          )
          order by f.number
        )
        from public.memberships m
        join public.flats f on f.id = m.flat_id
        left join public.flat_dues_balances b
          on b.tenant_id = m.tenant_id and b.flat_id = m.flat_id
        where m.tenant_id = p_tenant_id
          and m.user_id = uid
          and m.status = 'active'
          and m.flat_id is not null
      ),
      '[]'::jsonb
    )
  );
end;
$$;

revoke all on function public.get_dues_summary_v1(uuid, uuid) from public;
grant execute on function public.get_dues_summary_v1(uuid, uuid) to authenticated;
