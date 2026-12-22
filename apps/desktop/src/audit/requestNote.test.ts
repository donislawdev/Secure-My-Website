import assert from "node:assert/strict";
import { test } from "node:test";
import { requestNote } from "./requestNote.ts";
import { translator } from "../i18n.ts";

test("the form says what a scan sends, and only for the options that are on", () => {
  const t = translator("en");
  const note = (bearer: boolean, exposedFiles: boolean, ownPaths: number, preloadList = false) =>
    requestNote({ bearer, preloadList, exposedFiles, ownPaths }, t);
  const plain = t("app.requestNote");
  assert.equal(note(false, false, 0), plain);
  assert.equal(note(true, false, 0), t("auth.requestNote"));
  // Paths stay chosen while the option is off, and then none of them is asked for.
  assert.equal(note(false, false, 7), plain);

  const files = note(false, true, 0);
  assert.ok(files.startsWith(`${plain} Also up to `), files);
  const both = note(false, true, 7);
  assert.equal(both, `${files} And 7 requests for your paths on each site.`);
  assert.doesNotMatch(both, /[{}]/, "every number is filled in");

  const list = t("preloadList.requestNote");
  assert.match(list, /hstspreload/, "the note names who is asked");
  assert.equal(note(false, false, 0, true), `${plain} ${list}`);
  assert.equal(note(false, true, 0, true), files.replace(plain, `${plain} ${list}`));
});
