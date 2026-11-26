-- Expose invite + membership status on list_flats (no plaintext codes).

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
          'version', f.version,
          'invite_status', coalesce(inv.status, 'none'),
          'invite_role', inv.role,
          'invite_expires_at', inv.expires_at,
          'invite_created_at', inv.created_at,
          'members_count', coalesce(mem.members_count, 0)
        )
        order by b.name nulls last, f.number
      )
      from public.flats f
      left join public.blocks b on b.id = f.block_id
      left join lateral (
        select
          case
            when i.used_at is not null then 'used'
            when i.expires_at <= now() then 'expired'
            else 'pending'
          end as status,
          i.role,
          i.expires_at,
          i.created_at
        from public.invites i
        where i.tenant_id = f.tenant_id
          and i.flat_id = f.id
          and i.role = 'owner'
        order by
          case
            when i.used_at is null and i.expires_at > now() then 0
            when i.used_at is not null then 1
            else 2
          end,
          i.created_at desc
        limit 1
      ) inv on true
      left join lateral (
        select count(*)::int as members_count
        from public.memberships m
        where m.tenant_id = f.tenant_id
          and m.flat_id = f.id
          and m.status = 'active'
      ) mem on true
      where f.tenant_id = p_tenant_id
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_flats_v1(uuid) from public;
grant execute on function public.list_flats_v1(uuid) to authenticated;
