-- Provenza's database roles and the guard of the append-only audit tables
-- (docs/self-hosting.md#database-roles). Applied by deploy/scripts/db-roles.sh
-- as the PostgreSQL superuser, before and after every run of the migrations;
-- it can be applied any number of times.
--
--   the superuser (POSTGRES_USER)  creates the roles, owns the guard; used by
--                                  nothing else (backups and restores run as it
--                                  inside the postgres container)
--   owner_role (provenza_owner)    owns the tables; the migrations only
--   app_role   (provenza_app)      the API, worker and scheduler: read and write,
--                                  but on the append-only audit tables only
--                                  SELECT and INSERT
--
-- The append-only triggers (backend/app/models/audit_log.py) refuse UPDATE,
-- DELETE and TRUNCATE to everyone; only a table's owner can switch them off,
-- and the application does not own its tables. The owner cannot either: an
-- event trigger owned by the superuser refuses any DDL by another role on an
-- audit table (ALTER TABLE in every form - disabling or renaming triggers,
-- rewriting a column, row security), and checks after every DDL command that
-- each audit table still has exactly its two triggers, unchanged and enabled,
-- calling the superuser's function, with no rule or policy. Tables are known
-- by OID, not by name, so renaming one and putting another in its place does
-- not help.
--
-- psql variables: owner_role, app_role, owner_password, app_password.

\set ON_ERROR_STOP on
SET client_min_messages = warning;
BEGIN;

\o /dev/null
SELECT set_config('provenza_setup.owner', :'owner_role', true),
       set_config('provenza_setup.app', :'app_role', true),
       set_config('provenza_setup.owner_password', :'owner_password', true),
       set_config('provenza_setup.app_password', :'app_password', true);
\o

-- ------------------------------------------------------------------ the roles

DO $$
DECLARE
    o  text := current_setting('provenza_setup.owner');
    a  text := current_setting('provenza_setup.app');
    r  text;
BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        RAISE EXCEPTION 'provenza: apply this as the PostgreSQL superuser';
    END IF;
    IF o = a OR o = current_user OR a = current_user THEN
        RAISE EXCEPTION 'provenza: the owner, application and superuser roles must differ';
    END IF;
    FOREACH r IN ARRAY ARRAY[o, a] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I LOGIN', r);
        END IF;
        EXECUTE format('ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION '
                       'NOBYPASSRLS', r);
        IF EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles x ON x.oid = m.member WHERE x.rolname = r) THEN
            RAISE EXCEPTION 'provenza: role % is a member of another role; remove that membership first', r;
        END IF;
    END LOOP;
    EXECUTE format('ALTER ROLE %I PASSWORD %L', o, current_setting('provenza_setup.owner_password'));
    EXECUTE format('ALTER ROLE %I PASSWORD %L', a, current_setting('provenza_setup.app_password'));
    EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I, %I', current_database(), o, a);
    EXECUTE format('GRANT USAGE, CREATE ON SCHEMA public TO %I', o);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', a);
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
END
$$;

-- ------------------------------------------------------------------ ownership

DO $$
DECLARE
    o   text := current_setting('provenza_setup.owner');
    oid_o oid := (SELECT oid FROM pg_roles WHERE rolname = current_setting('provenza_setup.owner'));
    fn  oid := to_regprocedure('public.provenza_audit_append_only()');
    r   record;
BEGIN
    -- tables, views and their kin (a table's own sequences move with it)
    FOR r IN SELECT c.relname, c.relkind FROM pg_class c
             WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
               AND c.relowner <> oid_o
               AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                               AND d.objid = c.oid AND d.deptype = 'e') LOOP
        EXECUTE format('ALTER %s public.%I OWNER TO %I',
                       CASE r.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'
                                      WHEN 'f' THEN 'FOREIGN TABLE' ELSE 'TABLE' END, r.relname, o);
    END LOOP;
    FOR r IN SELECT c.relname FROM pg_class c
             WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'S' AND c.relowner <> oid_o
               AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                               AND d.objid = c.oid AND d.deptype IN ('a', 'i', 'e')) LOOP
        EXECUTE format('ALTER SEQUENCE public.%I OWNER TO %I', r.relname, o);
    END LOOP;
    -- enums, domains, ranges and standalone composite types
    FOR r IN SELECT t.typname FROM pg_type t
             WHERE t.typnamespace = 'public'::regnamespace AND t.typowner <> oid_o
               AND (t.typtype IN ('e', 'd', 'r')
                    OR (t.typtype = 'c' AND (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c'))
               AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass
                               AND d.objid = t.oid AND d.deptype = 'e') LOOP
        EXECUTE format('ALTER TYPE public.%I OWNER TO %I', r.typname, o);
    END LOOP;
    -- functions, except the append-only one: the superuser keeps that
    FOR r IN SELECT p.oid FROM pg_proc p
             WHERE p.pronamespace = 'public'::regnamespace AND p.proowner <> oid_o
               AND p.oid IS DISTINCT FROM fn
               AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                               AND d.objid = p.oid AND d.deptype = 'e') LOOP
        EXECUTE format('ALTER ROUTINE %s OWNER TO %I', r.oid::regprocedure, o);
    END LOOP;
    IF fn IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', fn::regprocedure, current_user);
    END IF;
END
$$;

-- ------------------------------------------------------------------ the application's rights

DO $$
DECLARE
    o  text := current_setting('provenza_setup.owner');
    a  text := current_setting('provenza_setup.app');
    fn oid := to_regprocedure('public.provenza_audit_append_only()');
    r  record;
BEGIN
    -- tables the migrations create from now on
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
                   'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', o, a);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
                   'GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO %I', o, a);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', a);
    EXECUTE format('GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO %I', a);
    -- the migrations' own bookkeeping is the owner's: Provenza's, and each module's
    -- (alembic_version_<name>, docs/modules.md)
    FOR r IN SELECT c.relname FROM pg_class c
             WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
               AND (c.relname = 'alembic_version' OR c.relname LIKE 'alembic\_version\_%') LOOP
        EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.%I FROM %I', r.relname, a);
    END LOOP;
    -- the append-only tables: read and add, nothing else
    FOR r IN SELECT DISTINCT c.relname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
             WHERE t.tgfoid = fn AND NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace LOOP
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON public.%I FROM %I, PUBLIC',
                       r.relname, a);
    END LOOP;
END
$$;

-- ------------------------------------------------------------------ the guard

CREATE SCHEMA IF NOT EXISTS provenza_guard;
ALTER SCHEMA provenza_guard OWNER TO CURRENT_USER;
REVOKE ALL ON SCHEMA provenza_guard FROM PUBLIC;
-- the event trigger runs as whoever issued the DDL: it may call the functions, nothing else
GRANT USAGE ON SCHEMA provenza_guard TO PUBLIC;

CREATE TABLE IF NOT EXISTS provenza_guard.protected (rel oid PRIMARY KEY, name text NOT NULL);
CREATE TABLE IF NOT EXISTS provenza_guard.guarded_function (fn oid PRIMARY KEY);
ALTER TABLE provenza_guard.protected OWNER TO CURRENT_USER;
ALTER TABLE provenza_guard.guarded_function OWNER TO CURRENT_USER;
REVOKE ALL ON provenza_guard.protected, provenza_guard.guarded_function FROM PUBLIC;

-- what is protected, by OID: the tables that carry the append-only triggers now
DELETE FROM provenza_guard.guarded_function;
INSERT INTO provenza_guard.guarded_function (fn)
SELECT to_regprocedure('public.provenza_audit_append_only()')
WHERE to_regprocedure('public.provenza_audit_append_only()') IS NOT NULL;
DELETE FROM provenza_guard.protected;
INSERT INTO provenza_guard.protected (rel, name)
SELECT DISTINCT c.oid, c.relname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
WHERE t.tgfoid = to_regprocedure('public.provenza_audit_append_only()') AND NOT t.tgisinternal
  AND c.relnamespace = 'public'::regnamespace;

CREATE OR REPLACE FUNCTION provenza_guard.is_protected(rel oid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $f$ SELECT EXISTS (SELECT 1 FROM provenza_guard.protected p WHERE p.rel = $1)
              OR EXISTS (SELECT 1 FROM provenza_guard.guarded_function g WHERE g.fn = $1) $f$;

-- Why an audit table is not as it must be, or NULL when every one is.
CREATE OR REPLACE FUNCTION provenza_guard.problem() RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $f$
DECLARE
    fn oid := (SELECT g.fn FROM provenza_guard.guarded_function g LIMIT 1);
    p  record;
BEGIN
    IF fn IS NULL THEN
        RETURN NULL;                       -- nothing to guard yet (an empty database)
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_proc f JOIN pg_roles r ON r.oid = f.proowner WHERE f.oid = fn AND r.rolsuper) THEN
        RETURN 'the append-only function was removed or changed owner';
    END IF;
    FOR p IN SELECT x.rel, x.name FROM provenza_guard.protected x LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = p.rel AND c.relname = p.name AND c.relkind = 'r'
                       AND c.relnamespace = 'public'::regnamespace AND NOT c.relrowsecurity) THEN
            RETURN p.name || ' was removed, renamed or moved, or given row security';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_rewrite w WHERE w.ev_class = p.rel)
           OR EXISTS (SELECT 1 FROM pg_policy y WHERE y.polrelid = p.rel) THEN
            RETURN p.name || ' was given a rule or a policy';
        END IF;
        IF (SELECT count(*) FROM pg_trigger t WHERE t.tgrelid = p.rel AND NOT t.tgisinternal) <> 2
           OR NOT EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = p.rel
                          AND t.tgname = p.name || '_append_only' AND t.tgfoid = fn
                          AND t.tgtype = 27 AND t.tgenabled IN ('O', 'A') AND t.tgqual IS NULL
                          AND t.tgattr::text = '' AND t.tgnargs = 0)
           OR NOT EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = p.rel
                          AND t.tgname = p.name || '_no_truncate' AND t.tgfoid = fn
                          AND t.tgtype = 34 AND t.tgenabled IN ('O', 'A') AND t.tgqual IS NULL
                          AND t.tgattr::text = '' AND t.tgnargs = 0) THEN
            RETURN p.name || ': its append-only triggers were changed';
        END IF;
    END LOOP;
    RETURN NULL;
END
$f$;

-- Runs as the role that issued the DDL; the superuser passes.
CREATE OR REPLACE FUNCTION provenza_guard.on_ddl() RETURNS event_trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $f$
DECLARE
    c   record;
    why text;
BEGIN
    IF (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        RETURN;
    END IF;
    IF TG_EVENT = 'ddl_command_end' THEN
        FOR c IN SELECT * FROM pg_event_trigger_ddl_commands() LOOP
            IF c.classid IN ('pg_class'::regclass, 'pg_proc'::regclass) AND provenza_guard.is_protected(c.objid) THEN
                RAISE EXCEPTION 'provenza: % on an append-only audit table is refused; only the superuser may',
                    c.command_tag USING ERRCODE = 'insufficient_privilege';
            END IF;
        END LOOP;
    ELSE
        FOR c IN SELECT * FROM pg_event_trigger_dropped_objects() LOOP
            IF c.classid IN ('pg_class'::regclass, 'pg_proc'::regclass) AND provenza_guard.is_protected(c.objid) THEN
                RAISE EXCEPTION 'provenza: dropping an append-only audit table is refused; only the superuser may'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        END LOOP;
    END IF;
    why := provenza_guard.problem();
    IF why IS NOT NULL THEN
        RAISE EXCEPTION 'provenza: refused, % (only the superuser may)', why USING ERRCODE = 'insufficient_privilege';
    END IF;
END
$f$;

ALTER FUNCTION provenza_guard.is_protected(oid) OWNER TO CURRENT_USER;
ALTER FUNCTION provenza_guard.problem() OWNER TO CURRENT_USER;
ALTER FUNCTION provenza_guard.on_ddl() OWNER TO CURRENT_USER;

DROP EVENT TRIGGER IF EXISTS provenza_guard_ddl;
DROP EVENT TRIGGER IF EXISTS provenza_guard_drop;
CREATE EVENT TRIGGER provenza_guard_ddl ON ddl_command_end EXECUTE FUNCTION provenza_guard.on_ddl();
CREATE EVENT TRIGGER provenza_guard_drop ON sql_drop EXECUTE FUNCTION provenza_guard.on_ddl();

-- the guard must hold right now: a broken audit table is not taken as the new normal
DO $$
DECLARE why text := provenza_guard.problem();
BEGIN
    IF why IS NOT NULL THEN
        RAISE EXCEPTION 'provenza: % - repair it before Provenza starts', why;
    END IF;
END
$$;

COMMIT;
