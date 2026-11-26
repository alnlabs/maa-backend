-- Raise ledger list ceiling for office CSV export (still capped)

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
  manage boolean;
  lim int;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.can_use(p_tenant_id, 'dues', 'view') then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  manage := public.can_use(p_tenant_id, 'dues', 'manage');
  lim := greatest(1, least(coalesce(p_limit, 50), case when manage then 5000 else 100 end));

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
