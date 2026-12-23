import assert from "node:assert/strict";
import { test } from "node:test";
import { formatElapsed, stepText } from "./progress.ts";
import type { ScanStep } from "./scan.ts";
import { translator } from "./i18n.ts";

test("a stopwatch shows minutes and seconds, and hours from an hour", () => {
  const cases: [number, string][] = [
    [0, "0:00"],
    [0.9, "0:00"],
    [42, "0:42"],
    [59.99, "0:59"],
    [60, "1:00"],
    [605, "10:05"],
    [3599, "59:59"],
    [3600, "1:00:00"],
    [3725, "1:02:05"],
    // A clock that went back or a value that is not a number never shows a negative time.
    [-5, "0:00"],
    [Number.NaN, "0:00"],
    [Number.POSITIVE_INFINITY, "0:00"],
  ];
  for (const [seconds, shown] of cases) assert.equal(formatElapsed(seconds), shown, `${seconds}`);
});

test("each step of a scan has its line in both languages", () => {
  const steps: ScanStep[] = [
    { kind: "page" },
    { kind: "http3" },
    { kind: "host" },
    { kind: "domain" },
    { kind: "ipv6" },
    { kind: "preloadList" },
    { kind: "cors" },
    { kind: "exposedFiles", place: "https://shop.test/app/", sent: 34, total: 72 },
    { kind: "listings", sent: 1, total: 5 },
    { kind: "sourceMaps", sent: 2, total: 3 },
  ];
  for (const language of ["en", "pl"] as const) {
    const t = translator(language);
    const lines = steps.map((step) => stepText(step, t));
    for (const line of lines) {
      assert.ok(line, language);
      // Every placeholder is filled.
      assert.doesNotMatch(line, /\{\w+\}/, language);
    }
    assert.equal(new Set(lines).size, steps.length, language);
    const lineOf = (kind: ScanStep["kind"]) =>
      lines[steps.findIndex((step) => step.kind === kind)] ?? "";
    assert.match(lineOf("exposedFiles"), /https:\/\/shop\.test\/app\/.*34.*72/, language);
    assert.match(lineOf("listings"), /1.*5/, language);
  }
  // A step a newer engine sends says nothing rather than something wrong.
  const unknown = { kind: "dns" } as unknown as ScanStep;
  assert.equal(stepText(unknown, translator("en")), null);
});
