import assert from "node:assert/strict";
import { test } from "node:test";
import { isObservedSettings, settingRows } from "./observedSettings.ts";
import { OTHER_SITE } from "./corsProbe.ts";
import cases from "../../../crates/header-audit/tests/fixtures/cors-probe.json" with { type: "json" };
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };

const wrap = (corsProbe: unknown) => ({
  hsts: null,
  nosniff: null,
  framing: null,
  corsProbe,
  facts: [],
});

test("the desktop reads back exactly the CORS probes the Rust import accepts", () => {
  assert.ok(cases.filter((c) => !c.valid).length > 20);
  for (const c of cases) assert.equal(isObservedSettings(wrap(c.probe)), c.valid, c.name);
});

test("the row of the preflight names what another site may send", () => {
  const t = (key: string) => (en as Record<string, string>)[key] ?? key;
  const shown = (name: string) => {
    const settings: unknown = wrap(cases.find((c) => c.name === name)!.probe);
    assert.ok(isObservedSettings(settings), name);
    const row = settingRows("cors", settings, t).at(-1)!;
    assert.equal(row.key, "corsProbe.preflight");
    return row.value;
  };
  for (const [name, text] of [
    [
      "a preflight that lets a site send JSON",
      "may send with the visitor's cookies: POST with JSON (HTTP 204)",
    ],
    [
      "a preflight that lets a site send only other methods",
      "may send without the visitor's cookies: PUT, PATCH, DELETE (HTTP 200)",
    ],
    ["a preflight answered with an error", "may not send JSON, PUT, PATCH or DELETE (HTTP 405)"],
    ["a preflight without an answer", `no answer. ${t("error.timeout")}`],
  ] as const) {
    assert.equal(shown(name), `${OTHER_SITE} - ${text}`);
  }
});

test("CORS probe rows name every request and the requests not sent in both languages", () => {
  for (const dictionary of [en, pl]) {
    const t = (key: string) => {
      assert.ok(Object.hasOwn(dictionary, key), key);
      return (dictionary as Record<string, string>)[key]!;
    };
    const every = cases.find((c) => c.name === "every test")!;
    const settings: unknown = wrap(every.probe);
    assert.ok(isObservedSettings(settings));
    const rows = settingRows("cors", settings, t).filter((r) => r.key.startsWith("corsProbe."));
    assert.deepEqual(
      rows.map((r) => r.key),
      ["corsProbe.otherSite", "corsProbe.null", "corsProbe.prefix", "corsProbe.http"],
    );
    assert.ok(rows[0]!.value.includes(OTHER_SITE));
    assert.ok(rows[1]!.value.includes("403"));
    assert.ok(rows[2]!.value.includes(t("corsProbe.allowedCredentials")));
    assert.ok(rows[2]!.value.endsWith(t("corsProbe.noVary")));
    assert.ok(rows[3]!.value.includes(t("error.timeout")));
    for (const row of rows) assert.ok(!/\{\w+\}/.test(row.value), row.value);
    const any = cases.find((c) => c.name === "only the first after any site was let in")!;
    const anySettings: unknown = wrap(any.probe);
    assert.ok(isObservedSettings(anySettings));
    const anyRows = settingRows("cors", anySettings, t);
    assert.deepEqual(
      anyRows.map((r) => r.key),
      ["corsProbe.otherSite", "corsProbe.rest"],
    );
    const slowed = cases.find((c) => c.name === "stops after the site asked to slow down")!;
    const slowedSettings: unknown = wrap(slowed.probe);
    assert.ok(isObservedSettings(slowedSettings));
    const slowedRows = settingRows("cors", slowedSettings, t);
    assert.deepEqual(
      slowedRows.map((r) => r.key),
      ["corsProbe.otherSite", "corsProbe.null", "corsProbe.rest"],
    );
    assert.ok(slowedRows[1]!.value.includes(t("corsProbe.rateLimited")));
    assert.equal(slowedRows[2]!.value, t("corsProbe.restRateLimited"));
  }
});
