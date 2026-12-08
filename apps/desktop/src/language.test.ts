import assert from "node:assert/strict";
import { test } from "node:test";
import type { Language } from "./i18n.ts";
import { isLanguage, serialSaver, startLanguage } from "./language.ts";

test("the window starts in the saved choice, then the system language, then English", () => {
  const cases: [saved: unknown, system: string[], expected: Language][] = [
    ["pl", ["en-US"], "pl"],
    ["en", ["pl-PL"], "en"],
    [null, ["pl-PL", "en-US"], "pl"],
    [null, ["en-US", "pl-PL"], "en"],
    // The first system language the window speaks wins.
    [null, ["de-DE", "pl"], "pl"],
    [null, ["pl_PL"], "pl"],
    [null, ["PL"], "pl"],
    [null, ["de-DE", "fr"], "en"],
    [null, [], "en"],
    [null, [""], "en"],
    // A saved value the window does not know counts as no choice.
    ["de", ["pl-PL"], "pl"],
    ["PL", [], "en"],
    [1, ["pl"], "pl"],
    [undefined, [], "en"],
  ];
  for (const [saved, system, expected] of cases)
    assert.equal(startLanguage(saved, system), expected, JSON.stringify([saved, system]));
  assert.ok(isLanguage("pl"));
  assert.ok(!isLanguage("pl-PL"));
});

test("choices are saved one after another and the last result is reported", async () => {
  const started: Language[] = [];
  const finish: ((ok: boolean) => void)[] = [];
  const reports: boolean[] = [];
  const save = serialSaver(
    (language) => {
      started.push(language);
      return new Promise((resolve, reject) =>
        finish.push((ok) => (ok ? resolve(undefined) : reject(new Error("write")))),
      );
    },
    (saved) => reports.push(saved),
  );

  const first = save("pl");
  const second = save("en");
  await Promise.resolve();
  // The second choice waits until the first save has finished.
  assert.deepEqual(started, ["pl"]);
  finish[0]!(false);
  await first;
  assert.deepEqual(reports, [false]);
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.deepEqual(started, ["pl", "en"]);
  finish[1]!(true);
  await second;
  assert.deepEqual(reports, [false, true]);
});

test("a save that throws at once does not stop the next one", async () => {
  const reports: boolean[] = [];
  let calls = 0;
  const save = serialSaver(
    () => {
      calls += 1;
      if (calls === 1) throw new Error("no backend");
      return Promise.resolve();
    },
    (saved) => reports.push(saved),
  );
  await save("pl");
  await save("en");
  assert.deepEqual(reports, [false, true]);
});
