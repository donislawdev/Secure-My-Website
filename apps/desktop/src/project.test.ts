import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import {
  isOpenedProject,
  projectError,
  projectErrorText,
  projectStatusText,
  type ProjectStatus,
} from "./project.ts";
import { addressRows } from "./addressRows.ts";
import { maxScanAddresses } from "./scan.ts";
import { translator } from "./i18n.ts";

const opened = {
  fileName: "shop.json",
  project: {
    schemaVersion: 1,
    addresses: ["https://shop.example.test/", "https://shop.example.test/search?q=shoes"],
    authentication: "none",
    probeHttp3: false,
    acceptedWarnings: [
      { check: "hsts", detail: "detail.hstsMissing", reason: "Known.", lastDay: "2027-03-31" },
    ],
  },
};

test("only a complete project from the backend fills the form", () => {
  assert.equal(isOpenedProject(opened), true);
  const changed = (project: Record<string, unknown>) => ({
    ...opened,
    project: { ...opened.project, ...project },
  });
  for (const broken of [
    null,
    { fileName: 7, project: opened.project },
    changed({ schemaVersion: 2 }),
    changed({ addresses: [] }),
    changed({ addresses: Array(maxScanAddresses + 1).fill("https://a.test/") }),
    changed({ addresses: ["https://a.test/", 1] }),
    changed({ authentication: "Bearer" }),
    changed({ probeHttp3: "false" }),
    changed({ acceptedWarnings: undefined }),
    changed({ acceptedWarnings: [{ check: "hsts", detail: "detail.hstsMissing" }] }),
  ]) {
    assert.equal(isOpenedProject(broken), false, JSON.stringify(broken));
  }
});

test("an opened project becomes rows in its own order", () => {
  const rows = addressRows();
  const filled = rows.from(opened.project.addresses);
  assert.deepEqual(
    filled.map((row) => row.url),
    opened.project.addresses,
  );
  assert.equal(new Set(filled.map((row) => row.key)).size, filled.length);
  assert.deepEqual(
    rows.from([]).map((row) => row.url),
    [""],
  );
});

test("errors from the backend keep only known keys and safe numbers", () => {
  assert.deepEqual(
    projectError({ key: "error.projectValue", setting: "probeHttp3", index: 2, line: 4 }, "x"),
    { key: "error.projectValue", setting: "probeHttp3", index: 2, line: 4 },
  );
  assert.deepEqual(projectError("error.projectRead", "error.projectWrite"), {
    key: "error.projectRead",
  });
  assert.deepEqual(
    projectError({ key: "error.notAKey", index: -1, line: 1.5 }, "error.projectWrite"),
    { key: "error.projectWrite" },
  );
  assert.deepEqual(projectError(new Error("boom"), "error.projectRead"), {
    key: "error.projectRead",
  });
  assert.deepEqual(projectError({ key: "error.acceptedOverlap", accepted: 3, first: 0 }, "x"), {
    key: "error.acceptedOverlap",
    accepted: 3,
    first: 0,
  });
});

test("every project line is filled text in both languages", () => {
  const statuses: ProjectStatus[] = [
    { kind: "hint" },
    { kind: "opening" },
    { kind: "saving" },
    { kind: "opened", fileName: "shop.json", bearer: false },
    { kind: "opened", fileName: "shop.json", bearer: true },
    { kind: "saved", fileName: "shop.json", bearer: false },
    { kind: "saved", fileName: "shop.json", bearer: true },
    { kind: "cancelled" },
    { kind: "error", error: { key: "error.projectValue", setting: "addresses" } },
    { kind: "error", error: { key: "error.projectSyntax", line: 3 } },
    {
      kind: "error",
      error: { key: "error.invalidUrl", index: 1 },
      address: { position: 2, source: "file" },
    },
    {
      kind: "error",
      error: { key: "error.invalidUrl", index: 1 },
      address: { position: 5, source: "form" },
    },
    {
      kind: "error",
      error: { key: "error.acceptedOverlap", accepted: 3, first: 0 },
      accepted: { position: 4, source: "file" },
    },
    {
      kind: "error",
      error: { key: "error.projectValue", setting: "lastDay", accepted: 0 },
      accepted: { position: 1, source: "form" },
    },
  ];
  for (const language of ["en", "pl"] as const) {
    const t = translator(language);
    for (const status of statuses) {
      const text = projectStatusText(status, t);
      assert.doesNotMatch(text, /\{\w+\}/, `${language} ${status.kind}: ${text}`);
      assert.notEqual(text, en["error.response"]);
    }
  }
  const t = translator("en");
  assert.match(projectStatusText(statuses[10] as ProjectStatus, t), /^Address 2 of the project: /);
  assert.match(projectStatusText(statuses[11] as ProjectStatus, t), /^Address 5: /);
  assert.equal(
    projectStatusText(statuses[12] as ProjectStatus, t),
    "Accepted warning 4 of the project: It covers the same warning as accepted warning 1. Keep only one of them.",
  );
  assert.match(
    projectStatusText(statuses[13] as ProjectStatus, t),
    /^Accepted warning 1: .*YYYY-MM-DD/,
  );
  // A name from the file that looks like a placeholder stays as it is.
  assert.match(
    projectErrorText({ key: "error.projectUnknown", setting: "{line}" }, t),
    /"\{line\}"/,
  );
  for (const key of Object.keys(en).filter((key) => key.startsWith("project."))) {
    assert.ok(Object.hasOwn(pl, key), key);
  }
});
