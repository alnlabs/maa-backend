-- Wordings: draft without dropping live overrides; publish batch; history restore

alter table public.tenant_labels
  alter column text drop not null;

alter table public.tenant_labels
  add column if not exists draft_text text;

comment on column public.tenant_labels.text is 'Published override; null means platform default is live';
comment on column public.tenant_labels.draft_text is 'Pending edit; residents never see this until publish';

-- Live labels: use published text column even when a draft is pending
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
  labels_version int := 1;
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
    labels_version := greatest(1, coalesce((t_row.settings ->> 'labels_version')::int, 1));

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
      on tl.key = lk.key
     and tl.tenant_id = active_tenant
     and tl.lang = 'en'
     and tl.text is not null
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
    'labels_version', labels_version,
    'is_platform_admin', public.is_platform_admin(),
    'minimum_app_version', min_app
  );

  return result;
end;
$$;

revoke all on function public.get_my_context_v1(uuid) from public;
grant execute on function public.get_my_context_v1(uuid) to authenticated;

create or replace function public._bump_labels_version(p_tenant_id uuid)
returns int
language plpgsql
security definer
set search_path = public
as $$
declare
  v int;
begin
  update public.tenants
  set settings = jsonb_set(
    coalesce(settings, '{}'::jsonb),
    '{labels_version}',
    to_jsonb(greatest(1, coalesce((settings ->> 'labels_version')::int, 1) + 1))
  )
  where id = p_tenant_id
  returning greatest(1, coalesce((settings ->> 'labels_version')::int, 1))
  into v;

  return coalesce(v, 1);
end;
$$;

revoke all on function public._bump_labels_version(uuid) from public;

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
          'published_text', tl.text,
          'draft_text', tl.draft_text,
          'current_text', coalesce(tl.draft_text, tl.text, lk.default_text),
          'is_override', tl.text is not null,
          'has_draft', tl.draft_text is not null,
          'status', case
            when tl.draft_text is not null then 'draft'
            when tl.text is not null then 'published'
            else null
          end,
          'editable', lk.editable,
          'max_length', lk.max_length,
          'placeholders', to_jsonb(lk.placeholders),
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

-- p_status: draft (default) | published
create or replace function public.set_wording_v1(
  p_tenant_id uuid,
  p_key text,
  p_text text,
  p_lang text default 'en',
  p_status public.label_status default 'draft'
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
  old_published text;
  old_draft text;
  ph text;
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

  -- Required placeholders must remain
  if lk.placeholders is not null then
    foreach ph in array lk.placeholders loop
      if position('{' || ph || '}' in body) = 0 then
        raise exception 'missing placeholder {%}', ph using errcode = '22023';
      end if;
    end loop;
  end if;

  select tl.text, tl.draft_text into old_published, old_draft
  from public.tenant_labels tl
  where tl.tenant_id = p_tenant_id and tl.key = p_key and tl.lang = lang;

  if p_status = 'draft' then
    insert into public.tenant_labels (tenant_id, key, lang, text, draft_text, status, updated_by, updated_at)
    values (p_tenant_id, p_key, lang, old_published, body, 'draft', uid, now())
    on conflict (tenant_id, key, lang) do update
    set draft_text = excluded.draft_text,
        status = 'draft',
        updated_by = uid,
        updated_at = now();
  else
    insert into public.tenant_labels (tenant_id, key, lang, text, draft_text, status, updated_by, updated_at)
    values (p_tenant_id, p_key, lang, body, null, 'published', uid, now())
    on conflict (tenant_id, key, lang) do update
    set text = excluded.text,
        draft_text = null,
        status = 'published',
        updated_by = uid,
        updated_at = now();

    insert into public.label_history (tenant_id, key, lang, old_text, new_text, changed_by)
    values (
      p_tenant_id, p_key, lang,
      coalesce(old_published, lk.default_text),
      body,
      uid
    );

    perform public._bump_labels_version(p_tenant_id);
  end if;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (
    p_tenant_id,
    uid,
    case when p_status = 'draft' then 'draft_wording' else 'set_wording' end,
    p_key
  );

  return jsonb_build_object(
    'key', p_key,
    'text', body,
    'lang', lang,
    'status', p_status
  );
end;
$$;

revoke all on function public.set_wording_v1(uuid, text, text, text, public.label_status) from public;
grant execute on function public.set_wording_v1(uuid, text, text, text, public.label_status) to authenticated;

-- Keep 4-arg overload for older clients (publishes immediately — prefer draft via 5-arg)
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
begin
  return public.set_wording_v1(p_tenant_id, p_key, p_text, p_lang, 'draft'::public.label_status);
end;
$$;

revoke all on function public.set_wording_v1(uuid, text, text, text) from public;
grant execute on function public.set_wording_v1(uuid, text, text, text) to authenticated;

create or replace function public.publish_wordings_v1(
  p_tenant_id uuid,
  p_lang text default 'en',
  p_keys text[] default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  lang text := coalesce(nullif(trim(p_lang), ''), 'en');
  r record;
  published int := 0;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  for r in
    select tl.key, tl.text as old_text, tl.draft_text, lk.default_text
    from public.tenant_labels tl
    join public.label_keys lk on lk.key = tl.key
    where tl.tenant_id = p_tenant_id
      and tl.lang = lang
      and tl.draft_text is not null
      and (p_keys is null or tl.key = any (p_keys))
  loop
    update public.tenant_labels
    set text = r.draft_text,
        draft_text = null,
        status = 'published',
        updated_by = uid,
        updated_at = now()
    where tenant_id = p_tenant_id and key = r.key and lang = lang;

    insert into public.label_history (tenant_id, key, lang, old_text, new_text, changed_by)
    values (
      p_tenant_id, r.key, lang,
      coalesce(r.old_text, r.default_text),
      r.draft_text,
      uid
    );

    published := published + 1;
  end loop;

  if published > 0 then
    perform public._bump_labels_version(p_tenant_id);
    insert into public.audit_log (tenant_id, actor_id, action, target)
    values (p_tenant_id, uid, 'publish_wordings', published::text);
  end if;

  return jsonb_build_object('published', published);
end;
$$;

revoke all on function public.publish_wordings_v1(uuid, text, text[]) from public;
grant execute on function public.publish_wordings_v1(uuid, text, text[]) to authenticated;

create or replace function public.discard_wording_draft_v1(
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
  published text;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select text into published
  from public.tenant_labels
  where tenant_id = p_tenant_id and key = p_key and lang = lang;

  if published is null then
    delete from public.tenant_labels
    where tenant_id = p_tenant_id and key = p_key and lang = lang;
  else
    update public.tenant_labels
    set draft_text = null,
        status = 'published',
        updated_by = uid,
        updated_at = now()
    where tenant_id = p_tenant_id and key = p_key and lang = lang;
  end if;

  return jsonb_build_object('key', p_key, 'discarded', true);
end;
$$;

revoke all on function public.discard_wording_draft_v1(uuid, text, text) from public;
grant execute on function public.discard_wording_draft_v1(uuid, text, text) to authenticated;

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
    perform public._bump_labels_version(p_tenant_id);
  end if;

  insert into public.audit_log (tenant_id, actor_id, action, target)
  values (p_tenant_id, uid, 'reset_wording', p_key);

  return jsonb_build_object('key', p_key, 'text', default_text, 'reset', true);
end;
$$;

revoke all on function public.reset_wording_v1(uuid, text, text) from public;
grant execute on function public.reset_wording_v1(uuid, text, text) to authenticated;

create or replace function public.list_wording_history_v1(
  p_tenant_id uuid,
  p_key text,
  p_lang text default 'en',
  p_limit int default 20
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  lang text := coalesce(nullif(trim(p_lang), ''), 'en');
  lim int := greatest(1, least(coalesce(p_limit, 20), 50));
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
          'id', h.id,
          'key', h.key,
          'old_text', h.old_text,
          'new_text', h.new_text,
          'changed_by', h.changed_by,
          'at', h.at
        )
        order by h.at desc
      )
      from (
        select *
        from public.label_history
        where tenant_id = p_tenant_id
          and key = p_key
          and lang = lang
        order by at desc
        limit lim
      ) h
    ),
    '[]'::jsonb
  );
end;
$$;

revoke all on function public.list_wording_history_v1(uuid, text, text, int) from public;
grant execute on function public.list_wording_history_v1(uuid, text, text, int) to authenticated;

create or replace function public.restore_wording_v1(
  p_tenant_id uuid,
  p_history_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  h public.label_history;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if not public.is_platform_admin()
     and not ('admin' = any (public.member_roles(p_tenant_id))) then
    raise exception 'not allowed' using errcode = '42501';
  end if;

  select * into h from public.label_history where id = p_history_id and tenant_id = p_tenant_id;
  if not found then
    raise exception 'history not found' using errcode = 'P0002';
  end if;

  -- Restore as a new draft from the history new_text (the value that was published then)
  return public.set_wording_v1(p_tenant_id, h.key, h.new_text, h.lang, 'draft'::public.label_status);
end;
$$;

revoke all on function public.restore_wording_v1(uuid, uuid) from public;
grant execute on function public.restore_wording_v1(uuid, uuid) to authenticated;
