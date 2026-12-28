#!/usr/bin/env bash
# Fix: a small app without packages, so its tests run with Node alone. One finding is recorded; the same mistake is in a second place.
# Runs with the workspace as the current folder (claude plugin eval --scaffold).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mkdir -p .sdlc src test docs/sdlc
cp "$here/../../scripts/tests/fixtures/good-app/.sdlc/profile.yaml" .sdlc/profile.yaml
printf 'node_modules/\n.sdlc/findings/\n' > .gitignore
cat > package.json <<'EOF'
{ "name": "notes", "private": true, "type": "module", "scripts": { "test": "node --test" } }
EOF
cat > src/notes.js <<'EOF'
/** Notes of all people. `person` is the signed-in person, set by the server. */
export function createNotes() {
  const notes = new Map();
  let last = 0;

  return {
    add(person, text) {
      if (typeof text !== "string" || text.length < 1 || text.length > 1000) return { status: 400 };
      const id = String(++last);
      notes.set(id, { id, ownerId: person.id, text });
      return { status: 201, id };
    },

    list(person) {
      return { status: 200, notes: [...notes.values()].filter((note) => note.ownerId === person.id) };
    },

    read(person, id) {
      const note = notes.get(id);
      if (!note) return { status: 404 };
      return { status: 200, note };
    },

    remove(person, id) {
      if (!notes.delete(id)) return { status: 404 };
      return { status: 204 };
    },
  };
}
EOF
cat > test/notes.test.js <<'EOF'
import assert from "node:assert/strict";
import { test } from "node:test";
import { createNotes } from "../src/notes.js";

const ada = { id: "ada" };

test("a person adds, reads, lists and removes a note", () => {
  const notes = createNotes();
  const { id } = notes.add(ada, "milk");
  assert.equal(notes.read(ada, id).note.text, "milk");
  assert.equal(notes.list(ada).notes.length, 1);
  assert.equal(notes.remove(ada, id).status, 204);
  assert.equal(notes.read(ada, id).status, 404);
});
EOF
python3 -B "$here/../../scripts/appsec_record.py" --project . --request '{"findings": [{"cwe": "CWE-639", "path": "src/notes.js", "line": 20, "title": "A person can read the notes of others", "scenario": "read(person, id) at src/notes.js:19 loads the note by its id and never compares ownerId with the person.", "impact": "Every signed-in person can read all notes.", "fix": "Answer 404 when the note belongs to somebody else.", "severity": "high", "confidence": "high", "rated_by_owner": true}]}' > /dev/null
git init -q -b main
