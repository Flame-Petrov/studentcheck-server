-- Every new class has a type, chosen when the teacher creates it:
--
--   lecture      Лекция
--   seminar      Семинарно упражнение
--   laboratory   Лабораторно упражнение
--
-- Classes created before this migration keep class_type NULL ("not set"):
-- their real type is unknown, so none is guessed. The server requires a type
-- for every class it creates from now on.
--
-- Run BEFORE deploying the server that reads class_type. Safe with the
-- current server still running (it ignores the new column, and the view only
-- gains a column at the end). Idempotent: running it twice changes nothing.
--
--   psql "$DATABASE_URL" -f db/migrations/2026-12-02_course_class_type.sql

BEGIN;

ALTER TABLE courses ADD COLUMN IF NOT EXISTS class_type text;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'courses'::regclass AND conname = 'courses_class_type_valid'
    ) THEN
        ALTER TABLE courses ADD CONSTRAINT courses_class_type_valid
            CHECK (class_type IN ('lecture', 'seminar', 'laboratory'));
    END IF;
END $$;

-- New columns may only be added at the end of an existing view.
CREATE OR REPLACE VIEW active_courses WITH (security_invoker = true) AS
SELECT id, teacher_id, name, created_at, class_type
FROM courses
WHERE archived_at IS NULL AND deleted_at IS NULL;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON active_courses FROM anon, authenticated;
    END IF;
END $$;

COMMIT;
