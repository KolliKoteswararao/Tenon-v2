-- Tenon initial schema. Targets Supabase Postgres (auth.users, auth.uid()).
--
-- Access model:
--   * RLS is enabled on every table.
--   * The worker and shields write scan and gateway data with the service_role
--     key, which bypasses RLS. Those tables have no write policy for users.
--   * anon can read public repositories, their scans, and published trust pages.
--   * gateway_receipts is append-only for every role.

create schema if not exists private;

-- Names that would let a stranger pose as Tenon, as part of the site, or as a
-- well known vendor. An operator adds a legitimate owner by changing this list.
create function private.is_reserved_slug(candidate text)
returns boolean
language sql
immutable
set search_path = ''
as $$
    select candidate ~ '^tenon(-|$)' or candidate = any (array[
        -- the site and its roles
        'admin', 'administrator', 'api', 'app', 'auth', 'billing', 'connect',
        'dashboard', 'directory', 'docs', 'help', 'official', 'root', 'scan',
        'security', 'status', 'support', 'system', 'trust', 'verified', 'www',
        -- brands
        'amazon', 'anthropic', 'apple', 'aws', 'chatgpt', 'claude', 'cloudflare',
        'cursor', 'discord', 'docker', 'gemini', 'github', 'gitlab', 'google',
        'linear', 'meta', 'microsoft', 'notion', 'openai', 'slack', 'stripe',
        'supabase', 'vercel', 'windsurf'
    ]);
$$;

-- ---------------------------------------------------------------------------
-- Tenancy
-- ---------------------------------------------------------------------------

create table public.organizations (
    id          uuid primary key default gen_random_uuid(),
    slug        text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$')
                check (not private.is_reserved_slug(slug)),
    name        text not null check (char_length(name) between 1 and 120),
    created_at  timestamptz not null default now()
);

create table public.organization_members (
    organization_id uuid not null references public.organizations (id) on delete cascade,
    user_id         uuid not null references auth.users (id) on delete cascade,
    role            text not null default 'member' check (role in ('owner', 'admin', 'member')),
    created_at      timestamptz not null default now(),
    primary key (organization_id, user_id)
);
create index organization_members_user_idx on public.organization_members (user_id);

-- security definer so that policies on organization_members do not recurse.
create function private.has_role(org uuid, roles text[])
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
    select exists (
        select 1 from public.organization_members m
        where m.organization_id = org
          and m.user_id = auth.uid()
          and m.role = any (roles)
    );
$$;

-- The only way a user creates an organization. Both rows are written in one
-- transaction, so there is never an organization without an owner, and the row
-- is returned even though RLS would hide it from an INSERT ... RETURNING.
create function public.create_organization(p_name text, p_slug text)
returns public.organizations
language plpgsql
security definer
set search_path = ''
as $$
declare
    created public.organizations;
begin
    if auth.uid() is null then
        raise exception 'authentication required' using errcode = '42501';
    end if;
    if private.is_reserved_slug(p_slug) then
        raise exception 'the slug "%" is reserved', p_slug using errcode = '23514';
    end if;
    insert into public.organizations (name, slug)
    values (p_name, p_slug)
    returning * into created;
    insert into public.organization_members (organization_id, user_id, role)
    values (created.id, auth.uid(), 'owner');
    return created;
end;
$$;

-- Supabase grants execute on new public functions to anon by default.
revoke all on function public.create_organization(text, text) from public, anon;
grant execute on function public.create_organization(text, text) to authenticated;

-- ---------------------------------------------------------------------------
-- Identities and tokens
-- ---------------------------------------------------------------------------

create table public.gateway_identities (
    id               uuid primary key default gen_random_uuid(),
    organization_id  uuid not null references public.organizations (id) on delete cascade,
    client_id        text not null check (client_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    kind             text not null check (kind in ('proxy', 'shield')),
    kid              text not null check (kid ~ '^[0-9a-f]{16}$'),
    public_key       text not null check (public_key ~ '^[0-9a-f]{64}$'),
    status           text not null default 'active' check (status in ('active', 'previous', 'revoked')),
    rotated_from_id  uuid,
    accept_until     timestamptz,
    -- receipts dated before this still verify; live frames never do
    revoked_at       timestamptz,
    created_at       timestamptz not null default now(),
    unique (organization_id, client_id, kid),
    unique (id, organization_id),
    -- a key can only replace a key of the same organization
    foreign key (rotated_from_id, organization_id)
        references public.gateway_identities (id, organization_id),
    check ((status = 'previous') = (accept_until is not null)),
    check ((status = 'revoked') = (revoked_at is not null))
);
create unique index gateway_identities_one_active_idx
    on public.gateway_identities (organization_id, client_id) where status = 'active';

create table public.api_tokens (
    id               uuid primary key default gen_random_uuid(),
    organization_id  uuid not null references public.organizations (id) on delete cascade,
    name             text not null check (char_length(name) between 1 and 80),
    -- SHA-256 of the token. The token itself is never stored.
    token_sha256     text not null unique check (token_sha256 ~ '^[0-9a-f]{64}$'),
    created_by       uuid references auth.users (id) on delete set null,
    created_at       timestamptz not null default now(),
    expires_at       timestamptz,
    last_used_at     timestamptz,
    revoked_at       timestamptz
);
create index api_tokens_org_idx on public.api_tokens (organization_id);

-- ---------------------------------------------------------------------------
-- Scanning
-- ---------------------------------------------------------------------------

create table public.repositories (
    id               uuid primary key default gen_random_uuid(),
    -- null for repositories scanned anonymously into the public directory
    organization_id  uuid references public.organizations (id) on delete cascade,
    provider         text not null default 'github' check (provider in ('github')),
    owner            text not null check (owner ~ '^[A-Za-z0-9._-]{1,100}$'),
    name             text not null check (name ~ '^[A-Za-z0-9._-]{1,100}$'),
    default_branch   text,
    is_public        boolean not null default false,
    created_at       timestamptz not null default now(),
    unique nulls not distinct (organization_id, provider, owner, name),
    -- A row nobody owns must be public, or nobody could ever read it.
    check (organization_id is not null or is_public)
);

create table public.scans (
    id                uuid primary key default gen_random_uuid(),
    repository_id     uuid not null references public.repositories (id) on delete cascade,
    commit_sha        text check (commit_sha ~ '^[0-9a-f]{40}$'),
    status            text not null default 'running' check (status in ('running', 'complete', 'failed')),
    error             text,
    score             integer check (score between 0 and 100),
    grade             text check (grade in ('A+', 'A', 'B', 'C', 'D', 'F')),
    total_repo_files  integer not null default 0 check (total_repo_files >= 0),
    files_scanned     integer not null default 0 check (files_scanned >= 0),
    duration_ms       integer check (duration_ms >= 0),
    lock_hash         text check (lock_hash ~ '^[0-9a-f]{64}$'),
    owasp_matrix_json jsonb not null default '[]'::jsonb check (jsonb_typeof(owasp_matrix_json) = 'array'),
    graph_json        jsonb not null default '{}'::jsonb check (jsonb_typeof(graph_json) = 'object'),
    created_at        timestamptz not null default now(),
    check (files_scanned <= total_repo_files),
    -- a finished matrix always has all 20 tiles
    check (status <> 'complete' or jsonb_array_length(owasp_matrix_json) = 20)
);
create index scans_repository_idx on public.scans (repository_id, created_at desc);

create table public.findings (
    id                  uuid primary key default gen_random_uuid(),
    scan_id             uuid not null references public.scans (id) on delete cascade,
    rule_id             text not null check (rule_id ~ '^TENON-[A-Z]+-[0-9]{2}$'),
    severity            text not null check (severity in ('critical', 'high', 'medium', 'low', 'info')),
    owasp_ids           text[] not null default '{}',
    title               text not null,
    file_path           text not null,
    line                integer check (line > 0),
    snippet             text,
    human_summary_json  jsonb not null check (jsonb_typeof(human_summary_json) = 'object'),
    exploit_chain_json  jsonb not null default '[]'::jsonb check (jsonb_typeof(exploit_chain_json) = 'array'),
    unified_diff        text,
    created_at          timestamptz not null default now()
);
create index findings_scan_idx on public.findings (scan_id);

create table public.mcp_lock_snapshots (
    id             uuid primary key default gen_random_uuid(),
    repository_id  uuid not null references public.repositories (id) on delete cascade,
    scan_id        uuid references public.scans (id) on delete set null,
    server_name    text not null,
    lock_hash      text not null check (lock_hash ~ '^[0-9a-f]{64}$'),
    tools_json     jsonb not null check (jsonb_typeof(tools_json) = 'object'),
    drift_diff     jsonb,
    created_at     timestamptz not null default now()
);
create index mcp_lock_snapshots_repo_idx
    on public.mcp_lock_snapshots (repository_id, server_name, created_at desc);

-- ---------------------------------------------------------------------------
-- Runtime gateway
-- ---------------------------------------------------------------------------

create table public.gateway_sessions (
    id                 text primary key check (id ~ '^[0-9a-f]{32}$'),
    organization_id    uuid not null references public.organizations (id) on delete restrict,
    identity_id        uuid not null,
    status             text not null default 'pending' check (status in ('pending', 'established', 'reset')),
    taint_state        text not null default 'CLEAN' check (taint_state in ('CLEAN', 'TAINTED')),
    lock_hash          text not null check (lock_hash ~ '^[0-9a-f]{64}$'),
    server_nonce       text not null,
    granted_scope      text[] not null default '{}'
                       check (granted_scope <@ array['read', 'write', 'shell', 'network']),
    listed_tools       text[] not null default '{}',
    quarantined_tools  text[] not null default '{}',
    -- 64-bit sliding replay window, shared by shield replicas
    replay_highest     bigint not null default 0 check (replay_highest >= 0),
    replay_bitmap      bigint not null default 0,
    created_at         timestamptz not null default now(),
    expires_at         timestamptz not null,
    unique (id, organization_id),
    foreign key (identity_id, organization_id)
        references public.gateway_identities (id, organization_id)
);
create index gateway_sessions_org_idx on public.gateway_sessions (organization_id, created_at desc);

create table public.gateway_receipts (
    organization_id  uuid not null references public.organizations (id) on delete restrict,
    -- which gateway's local chain this receipt belongs to
    chain_id         text not null,
    seq              bigint not null check (seq > 0),
    session_id       text not null,
    decision         text not null check (decision in ('ALLOW', 'BLOCK', 'HOLD', 'RST')),
    taint_state      text not null check (taint_state in ('CLEAN', 'TAINTED')),
    tool             text,
    -- exact canonical JSON that was hashed; jsonb would reorder it
    body             text not null,
    prev_hash        text not null check (prev_hash ~ '^[0-9a-f]{64}$'),
    hash             text not null check (hash ~ '^[0-9a-f]{64}$'),
    kid              text not null check (kid ~ '^[0-9a-f]{16}$'),
    signature        text not null check (signature ~ '^[0-9a-f]{128}$'),
    created_at       timestamptz not null default now(),
    primary key (organization_id, chain_id, seq),
    unique (organization_id, chain_id, hash),
    foreign key (session_id, organization_id)
        references public.gateway_sessions (id, organization_id) on delete restrict
);
create index gateway_receipts_session_idx on public.gateway_receipts (session_id, seq);

create function private.reject_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
    raise exception 'gateway_receipts is append-only';
end;
$$;

create trigger gateway_receipts_immutable
    before update or delete on public.gateway_receipts
    for each row execute function private.reject_mutation();
create trigger gateway_receipts_no_truncate
    before truncate on public.gateway_receipts
    for each statement execute function private.reject_mutation();

-- ---------------------------------------------------------------------------
-- Trust centers
-- ---------------------------------------------------------------------------

create table public.trust_centers (
    organization_id  uuid primary key references public.organizations (id) on delete cascade,
    slug             text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$')
                     check (not private.is_reserved_slug(slug)),
    display_name     text not null check (char_length(display_name) between 1 and 120),
    description      text,
    published        boolean not null default false,
    updated_at       timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- Row level security
-- ---------------------------------------------------------------------------

alter table public.organizations        enable row level security;
alter table public.organization_members enable row level security;
alter table public.gateway_identities   enable row level security;
alter table public.api_tokens           enable row level security;
alter table public.repositories         enable row level security;
alter table public.scans                enable row level security;
alter table public.findings             enable row level security;
alter table public.mcp_lock_snapshots   enable row level security;
alter table public.gateway_sessions     enable row level security;
alter table public.gateway_receipts     enable row level security;
alter table public.trust_centers        enable row level security;

create policy organizations_read on public.organizations for select to authenticated
    using (private.has_role(id, array['owner', 'admin', 'member']));
create policy organizations_update on public.organizations for update to authenticated
    using (private.has_role(id, array['owner', 'admin']))
    with check (private.has_role(id, array['owner', 'admin']));
create policy organizations_delete on public.organizations for delete to authenticated
    using (private.has_role(id, array['owner']));

create policy members_read on public.organization_members for select to authenticated
    using (private.has_role(organization_id, array['owner', 'admin', 'member']));
-- Owners manage everyone. Admins manage plain members only, so they cannot
-- promote themselves or remove an owner.
create policy members_owner on public.organization_members for all to authenticated
    using (private.has_role(organization_id, array['owner']))
    with check (private.has_role(organization_id, array['owner']));
create policy members_admin on public.organization_members for all to authenticated
    using (role = 'member' and private.has_role(organization_id, array['admin']))
    with check (role = 'member' and private.has_role(organization_id, array['admin']));

create policy identities_read on public.gateway_identities for select to authenticated
    using (private.has_role(organization_id, array['owner', 'admin', 'member']));
-- A key record is evidence for old receipts: users add keys and revoke them,
-- once. Nothing deletes or revives one. Rotation is the service_role's job.
create policy identities_insert on public.gateway_identities for insert to authenticated
    with check (private.has_role(organization_id, array['owner', 'admin']));
create policy identities_revoke on public.gateway_identities for update to authenticated
    using (revoked_at is null and private.has_role(organization_id, array['owner', 'admin']))
    with check (revoked_at is not null and private.has_role(organization_id, array['owner', 'admin']));

create policy tokens_manage on public.api_tokens for all to authenticated
    using (private.has_role(organization_id, array['owner', 'admin']))
    with check (private.has_role(organization_id, array['owner', 'admin']));

create policy repositories_read_public on public.repositories for select to anon, authenticated
    using (is_public);
create policy repositories_read_member on public.repositories for select to authenticated
    using (private.has_role(organization_id, array['owner', 'admin', 'member']));
create policy repositories_manage on public.repositories for all to authenticated
    using (private.has_role(organization_id, array['owner', 'admin']))
    with check (private.has_role(organization_id, array['owner', 'admin']));

-- These inherit visibility: the subquery is itself filtered by RLS.
create policy scans_read on public.scans for select to anon, authenticated
    using (exists (select 1 from public.repositories r where r.id = repository_id));
create policy findings_read on public.findings for select to anon, authenticated
    using (exists (select 1 from public.scans s where s.id = scan_id));
create policy lock_snapshots_read on public.mcp_lock_snapshots for select to anon, authenticated
    using (exists (select 1 from public.repositories r where r.id = repository_id));

create policy sessions_read on public.gateway_sessions for select to authenticated
    using (private.has_role(organization_id, array['owner', 'admin', 'member']));
create policy receipts_read on public.gateway_receipts for select to authenticated
    using (private.has_role(organization_id, array['owner', 'admin', 'member']));

create policy trust_read_published on public.trust_centers for select to anon, authenticated
    using (published);
create policy trust_read_member on public.trust_centers for select to authenticated
    using (private.has_role(organization_id, array['owner', 'admin', 'member']));
create policy trust_manage on public.trust_centers for all to authenticated
    using (private.has_role(organization_id, array['owner', 'admin']))
    with check (private.has_role(organization_id, array['owner', 'admin']));

-- ---------------------------------------------------------------------------
-- Grants. RLS filters rows; these limit which verbs exist at all.
-- ---------------------------------------------------------------------------

grant usage on schema private to anon, authenticated, service_role;
grant execute on all functions in schema private to anon, authenticated, service_role;

revoke all on
    public.organizations, public.organization_members, public.gateway_identities,
    public.api_tokens, public.repositories, public.scans, public.findings,
    public.mcp_lock_snapshots, public.gateway_sessions, public.gateway_receipts,
    public.trust_centers
from anon, authenticated;

grant select on
    public.repositories, public.scans, public.findings,
    public.mcp_lock_snapshots, public.trust_centers
to anon;

grant select on
    public.organizations, public.organization_members, public.gateway_identities,
    public.api_tokens, public.repositories, public.scans, public.findings,
    public.mcp_lock_snapshots, public.gateway_sessions, public.gateway_receipts,
    public.trust_centers
to authenticated;

grant update, delete on public.organizations to authenticated;
grant insert, update, delete on
    public.organization_members, public.api_tokens, public.repositories,
    public.trust_centers
to authenticated;
-- Only the columns revocation touches can change at all.
grant insert on public.gateway_identities to authenticated;
grant update (status, revoked_at, accept_until) on public.gateway_identities to authenticated;

grant all on
    public.organizations, public.organization_members, public.gateway_identities,
    public.api_tokens, public.repositories, public.scans, public.findings,
    public.mcp_lock_snapshots, public.gateway_sessions, public.trust_centers
to service_role;
grant select, insert on public.gateway_receipts to service_role;
revoke update, delete, truncate on public.gateway_receipts from service_role;
