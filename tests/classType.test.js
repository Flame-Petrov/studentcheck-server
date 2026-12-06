// Every new class has a type: lecture, seminar or laboratory. The server's
// list, the schema's CHECK constraint and the migration must agree, and the
// active_courses view must expose the column (class routes select it).
const assert = require("assert").strict;
const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const read = (...parts) => fs.readFileSync(path.join(root, ...parts), "utf8");

const server = read("server.js");
const schema = read("db", "schema.sql");
const migration = read("db", "migrations", "2026-12-02_course_class_type.sql");

const serverTypes = server.match(/const CLASS_TYPES = \[([^\]]*)\]/);
assert.ok(serverTypes, "server.js must define CLASS_TYPES");
assert.equal(serverTypes[1].replace(/"/g, "'").replace(/\s+/g, " ").trim(), "'lecture', 'seminar', 'laboratory'");

for (const [label, text] of [["schema.sql", schema], ["migration", migration]]) {
    assert.match(
        text,
        /CONSTRAINT courses_class_type_valid\s+CHECK \(class_type IN \('lecture', 'seminar', 'laboratory'\)\)/,
        `${label}: class_type constraint`
    );
    assert.match(
        text,
        /VIEW active_courses WITH \(security_invoker = true\) AS\s+SELECT id, teacher_id, name, created_at, class_type\s+FROM courses/,
        `${label}: active_courses must end with class_type`
    );
}

// POST /classes stores the type and refuses a class without one
assert.match(server, /if \(!CLASS_TYPES\.includes\(classType\)\)/);
assert.match(server, /INSERT INTO courses \(teacher_id, name, class_type\) VALUES \(\$1, \$2, \$3\)/);

// PUT /classes can change the type (validated against the same list), never clear it
const putClasses = server.slice(server.indexOf('app.put("/classes"'), server.indexOf("// ----------------- Class archive"));
assert.ok(putClasses.length > 0, "PUT /classes handler must exist");
assert.match(putClasses, /if \(hasType && !CLASS_TYPES\.includes\(classType\)\)/);
assert.match(putClasses, /sets\.push\(`class_type = \$\$\{params\.length\}`\)/);
assert.match(putClasses, /if \(!hasName && !hasType\)/);

console.log("classType.test.js: OK");
