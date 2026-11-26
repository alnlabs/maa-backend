-- Home attention strip + recent activity (single RPC)

create or replace function public.get_home_summary_v1(p_tenant_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  flat_ids uuid[];
  pending_visitors jsonb;
  unpaid_paise bigint := 0;
  unread_notices int := 0;
  open_requests int := 0;
  recent jsonb;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_tenant_member(p_tenant_id) and not public.is_platform_admin() then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select coalesce(array_agg(m.flat_id) filter (where m.flat_id is not null), '{}'::uuid[])
  into flat_ids
  from public.memberships m
  where m.tenant_id = p_tenant_id
    and m.user_id = uid
    and m.status = 'active';

  -- Pending walk-ins for own flats (or all if admin)
  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'id', v.id,
        'name', v.name,
        'phone', v.phone,
        'purpose', v.purpose,
        'flat_id', v.flat_id,
        'flat_number', f.number,
        'created_at', v.created_at
      )
      order by v.created_at asc
    ),
    '[]'::jsonb
  )
  into pending_visitors
  from public.visitors v
  join public.flats f on f.id = v.flat_id
  where v.tenant_id = p_tenant_id
    and v.status = 'pending'
    and (
      'admin' = any (public.member_roles(p_tenant_id))
      or v.flat_id = any (flat_ids)
    );

  if public.can_use(p_tenant_id, 'dues', 'view') then
    if 'admin' = any (public.member_roles(p_tenant_id)) then
      select coalesce(sum(b.balance_paise) filter (where b.balance_paise > 0), 0)
      into unpaid_paise
      from public.flat_dues_balances b
      where b.tenant_id = p_tenant_id;
    else
      select coalesce(sum(b.balance_paise) filter (where b.balance_paise > 0), 0)
      into unpaid_paise
      from public.flat_dues_balances b
      where b.tenant_id = p_tenant_id
        and b.flat_id = any (flat_ids);
    end if;
  end if;

  if public.can_use(p_tenant_id, 'notices', 'view') then
    select count(*)::int into unread_notices
    from public.notices n
    where n.tenant_id = p_tenant_id
      and not exists (
        select 1 from public.notice_reads nr
        where nr.notice_id = n.id and nr.user_id = uid
      );
  end if;

  if public.can_use(p_tenant_id, 'requests', 'view') then
    select count(*)::int into open_requests
    from public.requests r
    where r.tenant_id = p_tenant_id
      and r.status in ('open', 'in_progress')
      and (
        'admin' = any (public.member_roles(p_tenant_id))
        or 'staff' = any (public.member_roles(p_tenant_id))
        or r.created_by = uid
        or r.flat_id = any (flat_ids)
      );
  end if;

  select coalesce(
    jsonb_agg(feed.item order by (feed.item ->> 'at') desc),
    '[]'::jsonb
  )
  into recent
  from (
    select u.item
    from (
      (
        select jsonb_build_object(
          'kind', 'visitor',
          'id', v.id,
          'title', v.name,
          'detail', coalesce(v.status::text, ''),
          'at', v.created_at
        ) as item
        from public.visitors v
        where v.tenant_id = p_tenant_id
          and (
            'admin' = any (public.member_roles(p_tenant_id))
            or public.can_use(p_tenant_id, 'gate', 'view')
            or v.flat_id = any (flat_ids)
          )
        order by v.created_at desc
        limit 5
      )
      union all
      (
        select jsonb_build_object(
          'kind', 'request',
          'id', r.id,
          'title', r.title,
          'detail', r.status::text,
          'at', r.updated_at
        )
        from public.requests r
        where r.tenant_id = p_tenant_id
          and public.can_use(p_tenant_id, 'requests', 'view')
          and (
            'admin' = any (public.member_roles(p_tenant_id))
            or 'staff' = any (public.member_roles(p_tenant_id))
            or r.created_by = uid
            or r.flat_id = any (flat_ids)
          )
        order by r.updated_at desc
        limit 5
      )
      union all
      (
        select jsonb_build_object(
          'kind', 'notice',
          'id', n.id,
          'title', n.title,
          'detail', case when n.pinned then 'pinned' else 'notice' end,
          'at', n.created_at
        )
        from public.notices n
        where n.tenant_id = p_tenant_id
          and public.can_use(p_tenant_id, 'notices', 'view')
        order by n.created_at desc
        limit 5
      )
    ) u
    order by (u.item ->> 'at') desc
    limit 8
  ) feed;

  return jsonb_build_object(
    'pending_visitors', coalesce(pending_visitors, '[]'::jsonb),
    'pending_visitor_count', jsonb_array_length(coalesce(pending_visitors, '[]'::jsonb)),
    'unpaid_dues_paise', coalesce(unpaid_paise, 0),
    'unread_notices', coalesce(unread_notices, 0),
    'open_requests', coalesce(open_requests, 0),
    'recent', coalesce(recent, '[]'::jsonb)
  );
end;
$$;

revoke all on function public.get_home_summary_v1(uuid) from public;
grant execute on function public.get_home_summary_v1(uuid) to authenticated;
