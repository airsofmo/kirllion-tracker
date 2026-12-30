-- ============================================================================
-- Kirllion Score Tracker — Supabase PostgreSQL Schema & Security Setup
-- Zero-account, room-code isolated, PIN-guarded score syncing
-- Run this entire script in: Supabase Dashboard -> SQL Editor -> New Query
-- ============================================================================

create extension if not exists pgcrypto;

-- 1. Rooms table (lightweight shared room metadata)
create table if not exists public.rooms (
  code text primary key check (code ~ '^[A-Z0-9]{4,12}$'),
  name text not null default 'Kirllion Crew',
  formula text not null default 'tier' check (formula in ('raw', 'tier', 'linear', 'exponential')),
  week_start integer not null default 1 check (week_start between 0 and 6),
  created_at timestamptz not null default now()
);

-- 2. Players table (zero accounts: room_code + display_name + optional hashed 4-digit PIN)
create table if not exists public.players (
  id uuid primary key default gen_random_uuid(),
  room_code text not null references public.rooms(code) on delete cascade,
  display_name text not null check (char_length(trim(display_name)) between 1 and 32),
  avatar text not null default '🐙',
  color text not null default '#22d3ee',
  pin_hash text null, -- SHA-256 hex digest of "salt:pin" or pgcrypto crypt() hash
  created_at timestamptz not null default now(),
  unique (room_code, display_name)
);

-- 3. Scores table
create table if not exists public.scores (
  id uuid primary key default gen_random_uuid(),
  room_code text not null references public.rooms(code) on delete cascade,
  player_id uuid not null references public.players(id) on delete cascade,
  player_name text not null,
  score bigint not null check (score >= 0),
  difficulty_stars integer not null check (difficulty_stars between 1 and 5),
  difficulty_tier text not null check (difficulty_tier in ('Easy', 'Medium', 'Hard', 'Extreme', 'Custom')),
  custom_multiplier numeric(5,2) not null default 1.00 check (custom_multiplier between 0.10 and 10.00),
  mode_tag text not null default 'Daily Dive',
  proof_url text null,
  notes text null check (char_length(coalesce(notes, '')) <= 500),
  played_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_scores_room_played on public.scores (room_code, played_at desc);
create index if not exists idx_scores_room_player on public.scores (room_code, player_id);

-- 4. Activity log table (powers live activity feed)
create table if not exists public.activity_log (
  id uuid primary key default gen_random_uuid(),
  room_code text not null references public.rooms(code) on delete cascade,
  player_name text not null,
  action_type text not null check (action_type in ('score_added', 'score_updated', 'score_deleted', 'player_joined', 'room_updated')),
  message text not null,
  meta jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_activity_room_created on public.activity_log (room_code, created_at desc);

-- ============================================================================
-- Updated-at trigger
-- ============================================================================
create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists trg_scores_updated_at on public.scores;
create trigger trg_scores_updated_at
  before update on public.scores
  for each row execute function public.set_updated_at();

-- ============================================================================
-- Safe Public Player View (never leaks pin_hash to clients)
-- ============================================================================
create or replace view public.players_public as
select
  id,
  room_code,
  display_name,
  avatar,
  color,
  (pin_hash is not null) as has_pin,
  created_at
from public.players;

grant select on public.players_public to anon, authenticated;

-- ============================================================================
-- Row Level Security (RLS)
-- Zero-account access model: clients query by room_code; mutations guarded
-- by PIN-checking SECURITY DEFINER RPCs when a player sets a 4-digit PIN.
-- ============================================================================
alter table public.rooms enable row level security;
alter table public.players enable row level security;
alter table public.scores enable row level security;
alter table public.activity_log enable row level security;

-- Rooms policies
drop policy if exists "rooms_select_all" on public.rooms;
create policy "rooms_select_all" on public.rooms for select using (true);

drop policy if exists "rooms_insert_all" on public.rooms;
create policy "rooms_insert_all" on public.rooms for insert with check (true);

drop policy if exists "rooms_update_all" on public.rooms;
create policy "rooms_update_all" on public.rooms for update using (true) with check (true);

-- Players policies (read only via view or safe columns; insert via RPC or direct)
drop policy if exists "players_select_all" on public.players;
create policy "players_select_all" on public.players for select using (true);

drop policy if exists "players_insert_all" on public.players;
create policy "players_insert_all" on public.players for insert with check (true);

-- Scores policies (allow read & insert; updates/deletes go through RPCs to enforce PIN)
drop policy if exists "scores_select_all" on public.scores;
create policy "scores_select_all" on public.scores for select using (true);

drop policy if exists "scores_insert_all" on public.scores;
create policy "scores_insert_all" on public.scores for insert with check (true);

-- Direct update/delete blocked so PIN verification cannot be bypassed
drop policy if exists "scores_update_denied" on public.scores;
create policy "scores_update_denied" on public.scores for update using (false);

drop policy if exists "scores_delete_denied" on public.scores;
create policy "scores_delete_denied" on public.scores for delete using (false);

-- Activity log policies
drop policy if exists "activity_select_all" on public.activity_log;
create policy "activity_select_all" on public.activity_log for select using (true);

drop policy if exists "activity_insert_all" on public.activity_log;
create policy "activity_insert_all" on public.activity_log for insert with check (true);

-- ============================================================================
-- SECURITY DEFINER RPCs for Zero-Account PIN Auth
-- ============================================================================

-- Create or fetch a player in a room with an optional 4-digit PIN (bcrypt hashed)
create or replace function public.join_or_create_player(
  p_room_code text,
  p_display_name text,
  p_avatar text default '🐙',
  p_color text default '#22d3ee',
  p_pin text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_room text := upper(trim(p_room_code));
  v_name text := trim(p_display_name);
  v_player public.players;
  v_pin_clean text := nullif(trim(coalesce(p_pin, '')), '');
begin
  if v_room !~ '^[A-Z0-9]{4,12}$' then
    raise exception 'Room code must be 4-12 alphanumeric characters.';
  end if;

  if v_pin_clean is not null and v_pin_clean !~ '^[0-9]{4}$' then
    raise exception 'PIN must be exactly 4 digits.';
  end if;

  -- Ensure room exists
  insert into public.rooms (code)
  values (v_room)
  on conflict (code) do nothing;

  -- Check if player exists
  select * into v_player
  from public.players
  where room_code = v_room and lower(display_name) = lower(v_name);

  if found then
    if v_player.pin_hash is not null then
      if v_pin_clean is null or crypt(v_pin_clean, v_player.pin_hash) <> v_player.pin_hash then
        raise exception 'Invalid 4-digit PIN for player %.', v_player.display_name;
      end if;
    end if;

    return jsonb_build_object(
      'id', v_player.id,
      'room_code', v_player.room_code,
      'display_name', v_player.display_name,
      'avatar', v_player.avatar,
      'color', v_player.color,
      'has_pin', (v_player.pin_hash is not null)
    );
  end if;

  insert into public.players (room_code, display_name, avatar, color, pin_hash)
  values (
    v_room,
    v_name,
    coalesce(nullif(trim(p_avatar), ''), '🐙'),
    coalesce(nullif(trim(p_color), ''), '#22d3ee'),
    case when v_pin_clean is not null then crypt(v_pin_clean, gen_salt('bf')) else null end
  )
  returning * into v_player;

  insert into public.activity_log (room_code, player_name, action_type, message)
  values (v_room, v_player.display_name, 'player_joined', v_player.display_name || ' joined the room');

  return jsonb_build_object(
    'id', v_player.id,
    'room_code', v_player.room_code,
    'display_name', v_player.display_name,
    'avatar', v_player.avatar,
    'color', v_player.color,
    'has_pin', (v_player.pin_hash is not null)
  );
end;
$$;

-- Update a score (enforces PIN if the score owner has one set)
create or replace function public.update_score_with_pin(
  p_score_id uuid,
  p_pin text,
  p_score bigint,
  p_difficulty_stars integer,
  p_difficulty_tier text,
  p_custom_multiplier numeric,
  p_mode_tag text,
  p_notes text,
  p_played_at timestamptz
)
returns public.scores
language plpgsql
security definer
set search_path = public
as $$
declare
  v_score public.scores;
  v_player public.players;
  v_updated public.scores;
begin
  select * into v_score from public.scores where id = p_score_id;
  if not found then
    raise exception 'Score entry not found.';
  end if;

  select * into v_player from public.players where id = v_score.player_id;
  if v_player.pin_hash is not null then
    if coalesce(trim(p_pin), '') = '' or crypt(trim(p_pin), v_player.pin_hash) <> v_player.pin_hash then
      raise exception 'Incorrect 4-digit PIN. Only the owner can edit this score.';
    end if;
  end if;

  update public.scores
  set
    score = p_score,
    difficulty_stars = p_difficulty_stars,
    difficulty_tier = p_difficulty_tier,
    custom_multiplier = coalesce(p_custom_multiplier, 1.00),
    mode_tag = coalesce(nullif(trim(p_mode_tag), ''), 'Daily Dive'),
    notes = p_notes,
    played_at = coalesce(p_played_at, played_at)
  where id = p_score_id
  returning * into v_updated;

  insert into public.activity_log (room_code, player_name, action_type, message)
  values (
    v_updated.room_code,
    v_updated.player_name,
    'score_updated',
    v_updated.player_name || ' updated a score to ' || to_char(v_updated.score, 'FM999,999,999,999')
  );

  return v_updated;
end;
$$;

-- Delete a score (enforces PIN if the score owner has one set)
create or replace function public.delete_score_with_pin(
  p_score_id uuid,
  p_pin text
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_score public.scores;
  v_player public.players;
begin
  select * into v_score from public.scores where id = p_score_id;
  if not found then
    raise exception 'Score entry not found.';
  end if;

  select * into v_player from public.players where id = v_score.player_id;
  if v_player.pin_hash is not null then
    if coalesce(trim(p_pin), '') = '' or crypt(trim(p_pin), v_player.pin_hash) <> v_player.pin_hash then
      raise exception 'Incorrect 4-digit PIN. Only the owner can delete this score.';
    end if;
  end if;

  delete from public.scores where id = p_score_id;

  insert into public.activity_log (room_code, player_name, action_type, message)
  values (
    v_score.room_code,
    v_score.player_name,
    'score_deleted',
    v_score.player_name || ' deleted a ' || to_char(v_score.score, 'FM999,999,999,999') || ' run'
  );

  return true;
end;
$$;

-- ============================================================================
-- Realtime Publication (enables live instant sync across all friends' tabs)
-- ============================================================================
alter publication supabase_realtime add table public.rooms;
alter publication supabase_realtime add table public.players;
alter publication supabase_realtime add table public.scores;
alter publication supabase_realtime add table public.activity_log;

-- ============================================================================
-- Storage Bucket for Optional Screenshot/Proof Uploads
-- ============================================================================
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'kirllion-proofs',
  'kirllion-proofs',
  true,
  5242880, -- 5 MB max
  array['image/png', 'image/jpeg', 'image/webp', 'image/gif']
)
on conflict (id) do nothing;

drop policy if exists "proofs_public_read" on storage.objects;
create policy "proofs_public_read" on storage.objects
  for select using (bucket_id = 'kirllion-proofs');

drop policy if exists "proofs_public_upload" on storage.objects;
create policy "proofs_public_upload" on storage.objects
  for insert with check (bucket_id = 'kirllion-proofs');
