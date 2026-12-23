import assert from "node:assert/strict";
import { test } from "node:test";
import file from "../../../resources/checks.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import catalogFixture from "./catalog/fixture-report.json" with { type: "json" };
import { liveReport } from "./catalog/samples/reports.ts";
import { securePage } from "./catalog/samples/securePage.ts";
import { checkIds, evidenceNote, resultOf } from "./checks.ts";
import type { Finding, Report } from "./model.ts";
import { isReportable } from "./audit/status.ts";
import { isObservedSettings, settingRows, settingState } from "./observedSettings.ts";

const english: Record<string, string> = en;

/** Results with a text that the window would show as undetermined. */
const undescribed = (keys: readonly string[]) =>
  keys.filter((key) => key.startsWith("detail.") && resultOf(key) === undefined);

test("every result with a text is described, so none is shown as undetermined by mistake", () => {
  assert.deepEqual(undescribed(Object.keys(en)), []);
  assert.deepEqual(undescribed(["detail.planted", "guidance.planted"]), ["detail.planted"]);
});

test("every state of a setting has a text, also one read from the settings", () => {
  const settings: unknown = structuredClone(catalogFixture.settings);
  assert.ok(isObservedSettings(settings));
  const read = { ...settings, nosniff: "observed.absent" as const };
  read.facts = [{ labelKey: "fact.framing.xfo", valueKey: "value.undeclared" }];
  let fromSettings = 0;
  for (const detailKey of Object.keys(en).filter((key) => key.startsWith("detail."))) {
    const result = resultOf(detailKey)!;
    const finding = {
      id: result.check ?? "csp",
      status: "review" as const,
      titleKey: "check.csp",
      detailKey,
      guidanceKey: "guidance.csp",
    };
    const state = settingState(finding, read);
    assert.ok(Object.hasOwn(english, state), `${detailKey}: ${state}`);
    if (result.state !== "fromSettings") continue;
    fromSettings += 1;
    assert.notEqual(state, "state.unknown", detailKey);
  }
  assert.ok(fromSettings > 0);
});

test("the window shows the note of every check that has one", () => {
  const noted = file.checks.filter((check) => check.note !== undefined);
  assert.ok(noted.length > 0);
  for (const { id, note } of noted) {
    assert.ok(Object.hasOwn(english, note!.text), note!.text);
    assert.equal(evidenceNote(id, 1), note!.text);
    assert.equal(evidenceNote(id, 0), note!.when === "always" ? note!.text : undefined);
  }
  assert.equal(evidenceNote("mixed", 2), "mixed.scope");
  assert.equal(checkIds.length, new Set(checkIds).size);
});

test("only a problem of the site can be reported, not a check that could not judge it", () => {
  const finding = (status: Finding["status"], detailKey: string) => ({
    id: "framing",
    status,
    titleKey: "check.framing",
    detailKey,
    guidanceKey: "guidance.framing",
  });
  assert.ok(isReportable(finding("warning", "detail.framingMissing")));
  assert.ok(isReportable(finding("review", "detail.framingCspAny")));
  for (const status of ["pass", "info", "notApplicable"] as const)
    assert.ok(!isReportable(finding(status, "detail.framingMissing")), status);
  for (const detailKey of [
    "detail.framingCspUncertain",
    "detail.caaNoAnswer",
    "detail.pagePartial",
    "detail.redirectStopped",
    "detail.planted",
  ])
    assert.ok(!isReportable(finding("review", detailKey)), detailKey);
});

/** Checks that the component catalogue never shows with something found. */
const withoutExample = (reports: readonly Report[]) =>
  checkIds.filter((id) =>
    reports.every(
      ({ settings }) =>
        settingRows(id, settings, (key) => english[key] ?? key).length === 0 &&
        (id !== "permissions" || !settings.permissionPolicies),
    ),
  );

test("the component catalogue shows what every check found", () => {
  assert.deepEqual(withoutExample([liveReport, securePage]), []);
  assert.deepEqual(withoutExample([liveReport]), [
    "https",
    "hsts",
    "referrer",
    "mixed",
    "integrity",
    "cspload",
    "reporting",
    "redirect",
    "securitytxt",
    "caa",
    "dnssec",
    "ipv6",
    "spf",
    "dmarc",
    "mtasts",
    "preloadlist",
  ]);
});
