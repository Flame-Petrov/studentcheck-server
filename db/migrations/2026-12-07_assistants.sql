-- Assistants (Асистент): accounts a teacher creates for helpers.
--
--   users.role       gains 'assistant'
--   assistants       one row per assistant: the teacher who created it (only
--                    that teacher sees it) and deleted_at for deleted ones.
--                    A deleted assistant cannot log in, is removed from every
--                    class and keeps its users row, so class history still
--                    shows its name.
--   course_assistants  the classes a teacher assigned an assistant to
--   lessons.started_by who ran the scanner for the lesson. Before assistants
--                    only the class's teacher could, so existing lessons get
--                    the class's teacher.
--
-- Run BEFORE deploying the server that uses these tables. Safe with the
-- current server still running (it ignores the new tables and column).
-- Lessons the current server saves after this migration keep started_by NULL;
-- the new server reads NULL as the class's teacher (the only one who could
-- start them), and running this file again fills them in.
-- Idempotent: running it twice changes nothing.
--
--   psql "$DATABASE_URL" -f db/migrations/2026-12-07_assistants.sql

BEGIN;

-- The role CHECK was created inline (named users_role_check by Postgres).
-- Drop whatever CHECK on users mentions role, then add the new one.
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT con.conname
        FROM pg_constraint con
        WHERE con.conrelid = 'users'::regclass
          AND con.contype = 'c'
          AND pg_get_constraintdef(con.oid) ILIKE '%role%'
    LOOP
        EXECUTE format('ALTER TABLE users DROP CONSTRAINT %I', r.conname);
    END LOOP;
END $$;

ALTER TABLE users ADD CONSTRAINT users_role_check
    CHECK (role IN ('teacher', 'student', 'admin', 'assistant'));

CREATE TABLE IF NOT EXISTS assistants (
    user_id     bigint      PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    teacher_id  bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    deleted_at  timestamptz
);
CREATE INDEX IF NOT EXISTS idx_assistants_teacher ON assistants (teacher_id);

CREATE TABLE IF NOT EXISTS course_assistants (
    course_id     bigint      NOT NULL REFERENCES courses (id) ON DELETE CASCADE,
    assistant_id  bigint      NOT NULL REFERENCES assistants (user_id) ON DELETE CASCADE,
    assigned_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (course_id, assistant_id)
);
CREATE INDEX IF NOT EXISTS idx_course_assistants_assistant ON course_assistants (assistant_id);

ALTER TABLE lessons ADD COLUMN IF NOT EXISTS started_by bigint REFERENCES users (id) ON DELETE SET NULL;

UPDATE lessons l
SET started_by = c.teacher_id
FROM courses /* any state */ c
WHERE c.id = l.course_id
  AND l.started_by IS NULL;

ALTER TABLE assistants        ENABLE ROW LEVEL SECURITY;
ALTER TABLE course_assistants ENABLE ROW LEVEL SECURITY;

COMMIT;
