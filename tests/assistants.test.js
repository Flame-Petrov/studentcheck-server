// Assistants (Асистент): who may call which route, and the schema they need.
//
// An assistant token passes requireStaffAuth but gets 403 from
// requireTeacherAuth; requireClassAccess limits it to the classes it is
// assigned to. This test fails when a route moves to the wrong group, so an
// assistant can never reach a teacher-only action by accident.
const assert = require("assert").strict;
const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const read = (...parts) => fs.readFileSync(path.join(root, ...parts), "utf8");
const server = read("server.js");
const schema = read("db", "schema.sql");
const migration = read("db", "migrations", "2026-12-07_assistants.sql");

// "METHOD path" -> middleware names, from every app.<method>("path", ...) line
const routes = new Map();
for (const match of server.matchAll(/app\.(get|post|put|delete)\("([^"]+)",\s*([^)]*?)async\s*\(req, res\)/g)) {
    const middleware = match[3].split(",").map((s) => s.trim()).filter(Boolean);
    routes.set(`${match[1].toUpperCase()} ${match[2]}`, middleware);
}
// Routes whose handler is a named function
for (const match of server.matchAll(/app\.(get|post|put|delete)\("([^"]+)",\s*([A-Za-z, ]+?),\s*([A-Za-z]+Handler)\);/g)) {
    routes.set(`${match[1].toUpperCase()} ${match[2]}`, match[3].split(",").map((s) => s.trim()));
}
const uses = (route) => {
    assert.ok(routes.has(route), `route not found in server.js: ${route}`);
    return routes.get(route);
};

const TEACHER_ONLY = [
    "POST /classes", "PUT /classes", "DELETE /classes", "POST /classes/archive",
    "GET /classes/archived", "POST /classes/restore", "DELETE /classes/archived",
    "POST /class_students", "POST /class_students/remove", "GET /students",
    "POST /update_completed_classes_count",
    "GET /assistants", "POST /assistants", "PUT /assistants", "DELETE /assistants",
    "GET /classes/assistants", "POST /classes/assistants", "DELETE /classes/assistants",
];
for (const route of TEACHER_ONLY) {
    const middleware = uses(route);
    assert.ok(middleware.includes("requireTeacherAuth"), `${route} must stay teacher-only (requireTeacherAuth)`);
    assert.ok(!middleware.includes("requireStaffAuth"), `${route} must not accept assistants`);
}
// Class-scoped teacher routes check ownership
for (const route of ["GET /classes/assistants", "POST /classes/assistants", "DELETE /classes/assistants"]) {
    assert.ok(uses(route).includes("requireOwnedClass"), `${route} must check the class belongs to the teacher`);
}

// Teacher or assistant; with a class_id the assistant must be assigned to it
const STAFF_WITH_CLASS = [
    "GET /class_students", "POST /attendance/finish", "GET /attendance/timestamps",
    "GET /attendance/history", "GET /attendance/summary", "GET /classes/lessons", "GET /classes/lessons/detail",
];
for (const route of STAFF_WITH_CLASS) {
    const middleware = uses(route);
    assert.ok(middleware.includes("requireStaffAuth"), `${route}: requireStaffAuth`);
    assert.ok(middleware.includes("requireClassAccess"), `${route}: requireClassAccess (assigned classes only)`);
}
for (const route of ["GET /classes", "GET /statistics/students", "POST /support/chat", "GET /account"]) {
    assert.ok(uses(route).includes("requireStaffAuth"), `${route}: requireStaffAuth`);
}
assert.ok(uses("PUT /account/password").includes("requireAssistantAuth"), "PUT /account/password: assistants only");

// Billing stays the teacher's
assert.match(server, /app\.use\("\/api\/billing", createBillingRouter\(stripeService, requireTeacherAuth\)\)/);

// Routes that list classes for a staff member scope them by role
const staffListings = ["GET /classes", "GET /statistics/students"];
for (const route of staffListings) {
    const start = server.indexOf(`app.${route.split(" ")[0].toLowerCase()}("${route.split(" ")[1]}"`);
    assert.ok(start >= 0, `route not found in server.js: ${route}`);
    // The handler ends at the first "});" at the start of a line
    const body = server.slice(start, server.indexOf("\n});", start) + 4);
    assert.match(body, /classScopeSql\(req,/, `${route} must use classScopeSql (teacher's own / assistant's assigned classes)`);
    assert.doesNotMatch(body, /req\.authTeacherId/, `${route} must not read req.authTeacherId (unset for assistants)`);
}

// The scanner records who started the lesson
assert.match(server, /INSERT INTO lessons \(course_id, started_at, ended_at, client_session_id, started_by\)/);

// Schema and migration agree
for (const [label, text] of [["schema.sql", schema], ["migration", migration]]) {
    assert.match(text, /users_role_check\s+CHECK \(role IN \('teacher', 'student', 'admin', 'assistant'\)\)/, `${label}: role check`);
    assert.match(text, /CREATE TABLE (IF NOT EXISTS )?assistants \(\s+user_id\s+bigint\s+PRIMARY KEY REFERENCES users \(id\) ON DELETE CASCADE,\s+teacher_id\s+bigint\s+NOT NULL REFERENCES users \(id\) ON DELETE CASCADE,\s+deleted_at\s+timestamptz\s+\)/, `${label}: assistants table`);
    assert.match(text, /CREATE TABLE (IF NOT EXISTS )?course_assistants \(/, `${label}: course_assistants table`);
    assert.match(text, /PRIMARY KEY \(course_id, assistant_id\)/, `${label}: course_assistants key`);
    assert.match(text, /started_by\s+bigint\s+REFERENCES users \(id\) ON DELETE SET NULL/, `${label}: lessons.started_by`);
    assert.match(text, /ALTER TABLE assistants\s+ENABLE ROW LEVEL SECURITY/, `${label}: RLS on assistants`);
    assert.match(text, /ALTER TABLE course_assistants\s+ENABLE ROW LEVEL SECURITY/, `${label}: RLS on course_assistants`);
}
// Existing lessons were started by the class's teacher (the only one who could)
assert.match(migration, /UPDATE lessons l\s+SET started_by = c\.teacher_id/);

console.log("assistants.test.js: OK");
