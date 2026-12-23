import assert from "node:assert/strict";
import { test } from "node:test";
import { copyBugReport } from "./bugReport.ts";

test("the text goes to the clipboard whole, and only then the window says so", async () => {
  const copied: string[] = [];
  const outcome = await copyBugReport(Promise.resolve("## A\n\ntext\n"), async (text) => {
    copied.push(text);
  });
  assert.deepEqual(outcome, { kind: "copied" });
  assert.deepEqual(copied, ["## A\n\ntext\n"]);
});

test("a clipboard that refuses or is not there leaves the text to copy by hand", async () => {
  const byHand = { kind: "byHand", text: "text" };
  const refuse = () => Promise.reject(new Error("NotAllowedError"));
  assert.deepEqual(await copyBugReport(Promise.resolve("text"), refuse), byHand);
  assert.deepEqual(await copyBugReport(Promise.resolve("text"), undefined), byHand);
});

test("a report that could not be written is never called copied", async () => {
  let asked = false;
  const outcome = await copyBugReport(Promise.reject(new Error("error.bugReport")), async () => {
    asked = true;
  });
  assert.deepEqual(outcome, { kind: "failed" });
  assert.equal(asked, false);
});
