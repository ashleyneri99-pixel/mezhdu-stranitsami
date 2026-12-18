begin;

create table public.diaries (
  owner_id uuid primary key default auth.uid() references auth.users(id) on delete cascade,
  revision bigint not null check (revision > 0),
  snapshot jsonb not null,
  last_write uuid not null,
  updated_at timestamptz not null default now(),
  constraint diary_snapshot_shape check (
    jsonb_typeof(snapshot) = 'object'
    and (jsonb_typeof(snapshot->'works') = 'array') is true
    and (jsonb_typeof(snapshot->'sessions') = 'array') is true
    and (jsonb_typeof(snapshot->'profile') = 'object') is true
    and octet_length(snapshot::text) <= 4000000
  )
);

alter table public.diaries enable row level security;
revoke all on public.diaries from anon, authenticated;
grant select on public.diaries to authenticated;

create policy diaries_select_own on public.diaries
  for select to authenticated using (owner_id = (select auth.uid()));

-- Writes use a revision check and derive ownership exclusively from the JWT.
create function public.save_diary(expected_owner uuid, expected_revision bigint, next_snapshot jsonb, write_id uuid)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  account uuid := auth.uid();
  result bigint;
begin
  if account is null or account is distinct from expected_owner then
    raise exception 'Authentication required' using errcode = '42501';
  end if;
  if expected_revision is null or expected_revision < 0 or write_id is null or next_snapshot is null then
    raise exception 'Invalid write' using errcode = '22023';
  end if;

  if expected_revision = 0 then
    insert into public.diaries (owner_id, revision, snapshot, last_write)
    values (account, 1, next_snapshot, write_id)
    on conflict (owner_id) do nothing
    returning revision into result;
  else
    update public.diaries
    set snapshot = next_snapshot, revision = revision + 1, last_write = write_id, updated_at = now()
    where owner_id = account and revision = expected_revision
    returning revision into result;
  end if;

  if result is null then
    select revision into result from public.diaries
    where owner_id = account and last_write = write_id;
  end if;
  return result;
end;
$$;

revoke all on function public.save_diary(uuid, bigint, jsonb, uuid) from public, anon, authenticated;
grant execute on function public.save_diary(uuid, bigint, jsonb, uuid) to authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('diary-covers', 'diary-covers', false, 1048576, array['image/jpeg','image/png','image/webp']);

create policy diary_covers_select_own on storage.objects
  for select to authenticated using (
    bucket_id = 'diary-covers' and (storage.foldername(name))[1] = (select auth.uid())::text
  );

create policy diary_covers_insert_own on storage.objects
  for insert to authenticated with check (
    bucket_id = 'diary-covers' and name ~ ('^' || (select auth.uid())::text || '/[a-f0-9]{64}$')
  );

commit;
