-- Classes are archived instead of deleted; "deleting" from the archive only
-- hides them. Nothing is removed from the database by the app any more.
--
--   active    archived_at NULL                   shown everywhere
--   archived  archived_at set, deleted_at NULL   only in the teacher's archive; can be restored
--   deleted   deleted_at set (only from archive) hidden everywhere, kept with all its data
--
-- Run BEFORE deploying the server that uses active_courses. Safe with the
-- current server still running (it ignores the new columns and view).
-- Idempotent: running it twice changes nothing.
--
--   psql "$DATABASE_URL" -f db/migrations/2026-11-03_archive_courses.sql

BEGIN;

ALTER TABLE courses ADD COLUMN IF NOT EXISTS archived_at timestamptz;
ALTER TABLE courses ADD COLUMN IF NOT EXISTS deleted_at  timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'courses'::regclass AND conname = 'courses_deleted_after_archive'
    ) THEN
        ALTER TABLE courses ADD CONSTRAINT courses_deleted_after_archive
            CHECK (deleted_at IS NULL OR archived_at IS NOT NULL);
    END IF;
END $$;

-- The old rule "name unique per teacher" (whatever it is called) would stop a
-- teacher from creating a class with the name of an archived one. Drop it...
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT con.conname
        FROM pg_constraint con
        WHERE con.conrelid = 'courses'::regclass
          AND con.contype = 'u'
          AND (
              SELECT array_agg(att.attname::text ORDER BY att.attname::text)
              FROM unnest(con.conkey) AS k(attnum)
              JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = k.attnum
          ) = ARRAY['name', 'teacher_id']
    LOOP
        RAISE NOTICE 'Dropping unique constraint %', r.conname;
        EXECUTE format('ALTER TABLE courses DROP CONSTRAINT %I', r.conname);
    END LOOP;
END $$;

-- ...and keep it for active classes only.
CREATE UNIQUE INDEX IF NOT EXISTS courses_teacher_name_active ON courses (teacher_id, name)
    WHERE archived_at IS NULL AND deleted_at IS NULL;

CREATE OR REPLACE VIEW active_courses WITH (security_invoker = true) AS
SELECT id, teacher_id, name, created_at
FROM courses
WHERE archived_at IS NULL AND deleted_at IS NULL;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON active_courses FROM anon, authenticated;
    END IF;
END $$;

-- Report anything else that still makes names unique regardless of state
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT i.relname AS index_name
        FROM pg_index x
        JOIN pg_class i ON i.oid = x.indexrelid
        WHERE x.indrelid = 'courses'::regclass
          AND x.indisunique
          AND x.indpred IS NULL
          AND NOT x.indisprimary
    LOOP
        RAISE WARNING 'courses still has the unconditional unique index %; archived classes will block new classes with the same name', r.index_name;
    END LOOP;
END $$;

COMMIT;
