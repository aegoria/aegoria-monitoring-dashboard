import assert from "node:assert/strict";
import { test } from "node:test";

import { csvEscape } from "../src/lib/format.ts";

test("a cell stays one cell", () => {
  assert.equal(csvEscape("web-prod-01"), "web-prod-01");
  assert.equal(csvEscape(null), "");
  assert.equal(csvEscape(0.93), "0.93");
  assert.equal(csvEscape('she said "no", twice'), '"she said ""no"", twice"');
  for (const text of ["a\nb", "a\rb", "a\tb", "a;b"]) assert.equal(csvEscape(text), `"${text}"`);
});

test("no spreadsheet runs what a stranger wrote into a log", () => {
  assert.equal(csvEscape("=1+1"), "'=1+1");
  assert.equal(csvEscape("@sum(a1)"), "'@sum(a1)");
  assert.equal(csvEscape("  -1"), "  '-1");
  // where columns end with a semicolon or a tab, these would start a cell of their own
  assert.equal(csvEscape("user a;=1+1"), "\"user a;'=1+1\"");
  assert.equal(csvEscape("user a\t +1"), "\"user a\t '+1\"");
  assert.equal(csvEscape("user a\r\n=1+1"), "\"user a\r\n'=1+1\"");
  // ordinary text is left as it is
  for (const text of ["a=b", "2026-12-01", "alice@web-01", "root; id"]) {
    assert.equal(csvEscape(text).replaceAll('"', ""), text);
  }
});
