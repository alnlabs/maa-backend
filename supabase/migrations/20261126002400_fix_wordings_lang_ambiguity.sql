-- Fix PL/pgSQL variable "lang" clashing with tenant_labels.lang / label_history.lang
-- (ERROR 42702: column reference "lang" is ambiguous)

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
  v_lang text := coalesce(nullif(trim(p_lang), ''), 'en');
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
       and tl.lang = v_lang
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
  v_lang text := coalesce(nullif(trim(p_lang), ''), 'en');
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

  if lk.placeholders is not null then
    foreach ph in array lk.placeholders loop
      if position('{' || ph || '}' in body) = 0 then
        raise exception 'missing placeholder {%}', ph using errcode = '22023';
      end if;
    end loop;
  end if;

  select tl.text, tl.draft_text into old_published, old_draft
  from public.tenant_labels tl
  where tl.tenant_id = p_tenant_id and tl.key = p_key and tl.lang = v_lang;

  if p_status = 'draft' then
    insert into public.tenant_labels (tenant_id, key, lang, text, draft_text, status, updated_by, updated_at)
    values (p_tenant_id, p_key, v_lang, old_published, body, 'draft', uid, now())
    on conflict (tenant_id, key, lang) do update
    set draft_text = excluded.draft_text,
        status = 'draft',
        updated_by = uid,
        updated_at = now();
  else
    insert into public.tenant_labels (tenant_id, key, lang, text, draft_text, status, updated_by, updated_at)
    values (p_tenant_id, p_key, v_lang, body, null, 'published', uid, now())
    on conflict (tenant_id, key, lang) do update
    set text = excluded.text,
        draft_text = null,
        status = 'published',
        updated_by = uid,
        updated_at = now();

    insert into public.label_history (tenant_id, key, lang, old_text, new_text, changed_by)
    values (
      p_tenant_id, p_key, v_lang,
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
    'lang', v_lang,
    'status', p_status
  );
end;
$$;

revoke all on function public.set_wording_v1(uuid, text, text, text, public.label_status) from public;
grant execute on function public.set_wording_v1(uuid, text, text, text, public.label_status) to authenticated;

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
  v_lang text := coalesce(nullif(trim(p_lang), ''), 'en');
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
      and tl.lang = v_lang
      and tl.draft_text is not null
      and (p_keys is null or tl.key = any (p_keys))
  loop
    update public.tenant_labels
    set text = r.draft_text,
        draft_text = null,
        status = 'published',
        updated_by = uid,
        updated_at = now()
    where tenant_id = p_tenant_id and key = r.key and lang = v_lang;

    insert into public.label_history (tenant_id, key, lang, old_text, new_text, changed_by)
    values (
      p_tenant_id, r.key, v_lang,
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
  v_lang text := coalesce(nullif(trim(p_lang), ''), 'en');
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
  where tenant_id = p_tenant_id and key = p_key and lang = v_lang;

  if published is null then
    delete from public.tenant_labels
    where tenant_id = p_tenant_id and key = p_key and lang = v_lang;
  else
    update public.tenant_labels
    set draft_text = null,
        status = 'published',
        updated_by = uid,
        updated_at = now()
    where tenant_id = p_tenant_id and key = p_key and lang = v_lang;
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
  v_lang text := coalesce(nullif(trim(p_lang), ''), 'en');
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
  where tenant_id = p_tenant_id and key = p_key and lang = v_lang;

  delete from public.tenant_labels
  where tenant_id = p_tenant_id and key = p_key and lang = v_lang;

  if old_text is not null then
    insert into public.label_history (tenant_id, key, lang, old_text, new_text, changed_by)
    values (p_tenant_id, p_key, v_lang, old_text, default_text, uid);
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
  v_lang text := coalesce(nullif(trim(p_lang), ''), 'en');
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
          and lang = v_lang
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
