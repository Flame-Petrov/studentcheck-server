// Archived and deleted classes must stay hidden: every read of classes goes
// through the active_courses view. A query that really needs classes in any
// state (the archive endpoints) marks it with /* any state */ right after the
// table name. This test fails when a new query reads `courses` directly.
const assert = require("assert").strict;
const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const files = [
    "server.js",
    "billingRoutes.js",
    "backupService.js",
    ...fs.readdirSync(path.join(root, "security")).filter((f) => f.endsWith(".js")).map((f) => path.join("security", f)),
];

const problems = [];
for (const file of files) {
    const full = path.join(root, file);
    if (!fs.existsSync(full)) continue;
    const lines = fs.readFileSync(full, "utf8").split(/\r?\n/);
    lines.forEach((line, index) => {
        // Reads: FROM courses / JOIN courses without the marker
        const readPattern = /\b(FROM|JOIN)\s+courses\b(?!\s*\/\*\s*any state\s*\*\/)/gi;
        if (readPattern.test(line)) problems.push(`${file}:${index + 1} reads courses directly: ${line.trim()}`);
        // The app never removes a class
        if (/\bDELETE\s+FROM\s+courses\b/i.test(line)) problems.push(`${file}:${index + 1} deletes from courses: ${line.trim()}`);
    });
}

assert.deepEqual(problems, [], `\n${problems.join("\n")}\nUse active_courses, or add /* any state */ after "courses" if every state is really wanted.`);

// The migration and the schema define the same view and index
const schema = fs.readFileSync(path.join(root, "db", "schema.sql"), "utf8");
const migration = fs.readFileSync(path.join(root, "db", "migrations", "2026-11-03_archive_courses.sql"), "utf8");
for (const text of [schema, migration]) {
    assert.match(text, /CREATE (OR REPLACE )?VIEW active_courses/);
    assert.match(text, /courses_teacher_name_active ON courses \(teacher_id, name\)\s+WHERE archived_at IS NULL AND deleted_at IS NULL/);
}
assert.doesNotMatch(schema, /UNIQUE \(teacher_id, name\)/, "schema.sql must not keep the unconditional unique name rule");

console.log("classArchive.test.js: OK");
