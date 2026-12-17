-- =====================================================================
-- 0005  Transactional operations for related mutations
--
-- A PostgREST/supabase-js call is one HTTP request = one transaction, but a Server Action that issues
-- several calls (update a skill, then delete links, then insert links) can fail half-way. These functions
-- do each multi-step change inside ONE transaction: it either fully applies or fully rolls back.
--
-- SECURITY INVOKER: they run with the caller's privileges, so Row Level Security still applies. A caller
-- who is not the owner cannot change anything through them. EXECUTE is granted to `authenticated` only.
-- =====================================================================

-- Create or update a skill together with its related projects, atomically.
create or replace function public.save_skill(
  p_id uuid, p_name text, p_category text, p_description text,
  p_sort_order integer, p_status public.content_status, p_project_ids uuid[]
) returns uuid
language plpgsql security invoker set search_path = ''
as $$
declare v_id uuid;
begin
  if p_id is null then
    insert into public.skills (name, category, description, sort_order, status)
    values (p_name, p_category, p_description, p_sort_order, p_status)
    returning id into v_id;
  else
    update public.skills
       set name = p_name, category = p_category, description = p_description, sort_order = p_sort_order, status = p_status
     where id = p_id
    returning id into v_id;
    if v_id is null then
      raise exception 'skill % not found', p_id using errcode = 'P0002';
    end if;
  end if;

  delete from public.skill_projects
   where skill_id = v_id and not (project_id = any (coalesce(p_project_ids, '{}'::uuid[])));
  insert into public.skill_projects (skill_id, project_id)
  select v_id, x from unnest(coalesce(p_project_ids, '{}'::uuid[])) as x
  on conflict do nothing;   -- an unknown project id violates the foreign key and rolls EVERYTHING back
  return v_id;
end $$;

-- Re-number sort_order for the given ids in the given order, all or nothing.
create or replace function public.reorder_content(p_table text, p_ids uuid[])
returns void
language plpgsql security invoker set search_path = ''
as $$
declare v_count bigint;
begin
  if p_table not in ('experiences', 'projects', 'certifications', 'skills', 'achievements', 'education') then
    raise exception 'reorder not allowed for table %', p_table using errcode = '22023';
  end if;
  if p_ids is null or cardinality(p_ids) = 0 then return; end if;
  if (select count(distinct x) from unnest(p_ids) as x) <> cardinality(p_ids) then
    raise exception 'duplicate ids in reorder list' using errcode = '22023';
  end if;
  execute format(
    'update public.%I t set sort_order = o.ord::integer * 10 from unnest($1) with ordinality as o(id, ord) where t.id = o.id', p_table)
  using p_ids;
  get diagnostics v_count = row_count;
  if v_count <> cardinality(p_ids) then   -- an id was missing, or RLS hid the rows: undo everything
    raise exception 'reorder affected % of % rows', v_count, cardinality(p_ids) using errcode = 'P0002';
  end if;
end $$;

-- Same for the screenshots of one project.
create or replace function public.reorder_project_images(p_project_id uuid, p_ids uuid[])
returns void
language plpgsql security invoker set search_path = ''
as $$
declare v_count bigint;
begin
  if p_ids is null or cardinality(p_ids) = 0 then return; end if;
  if (select count(distinct x) from unnest(p_ids) as x) <> cardinality(p_ids) then
    raise exception 'duplicate ids in reorder list' using errcode = '22023';
  end if;
  update public.project_images t set sort_order = o.ord::integer * 10
    from unnest(p_ids) with ordinality as o(id, ord)
   where t.id = o.id and t.project_id = p_project_id;
  get diagnostics v_count = row_count;
  if v_count <> cardinality(p_ids) then
    raise exception 'reorder affected % of % rows', v_count, cardinality(p_ids) using errcode = 'P0002';
  end if;
end $$;

revoke all on function public.save_skill(uuid, text, text, text, integer, public.content_status, uuid[]) from public, anon, authenticated;
revoke all on function public.reorder_content(text, uuid[]) from public, anon, authenticated;
revoke all on function public.reorder_project_images(uuid, uuid[]) from public, anon, authenticated;
grant execute on function public.save_skill(uuid, text, text, text, integer, public.content_status, uuid[]) to authenticated;
grant execute on function public.reorder_content(text, uuid[]) to authenticated;
grant execute on function public.reorder_project_images(uuid, uuid[]) to authenticated;
