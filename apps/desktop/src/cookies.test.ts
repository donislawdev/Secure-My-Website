import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import {
  cookieLifetime,
  cookieName,
  cookieRows,
  cookieScope,
  cookieNotes,
  isCookieInventory,
  type CookieRecord,
} from "./cookies.ts";
import {
  isObservedSettings,
  settingRows,
  settingState,
  type ObservedSettings,
} from "./observedSettings.ts";

const translators = [en, pl].map(
  (dictionary: Record<string, string>) => (key: string) => dictionary[key] ?? key,
);

function record(changes: Partial<CookieRecord> = {}): CookieRecord {
  return {
    name: "__Host-sid",
    channel: "https",
    effect: "persistent",
    seconds: 2_592_000,
    secure: true,
    httpOnly: true,
    sameSite: "lax",
    domain: null,
    path: "root",
    status: "pass",
    notes: [],
    ...changes,
  };
}

test("saved cookie inventories open only in shapes the Rust reader accepts", () => {
  const valid = { observed: 2, records: [record()] };
  assert.equal(isCookieInventory(valid), true);
  assert.equal(
    isObservedSettings({ hsts: null, nosniff: null, framing: null, cookies: valid }),
    true,
  );
  const rejected = record({ effect: "rejected", notes: ["rejectedDomain"], status: "warning" });
  delete rejected.seconds;
  assert.equal(isCookieInventory({ observed: 1, records: [rejected] }), true);
  for (const broken of [
    { observed: 0, records: [] },
    { observed: 769, records: [] },
    { observed: 1.5, records: [] },
    { observed: 1, records: [record(), record()] },
    { observed: 30, records: Array.from({ length: 25 }, () => record()) },
    { observed: 1, records: [record({ name: "a\u001b[2J" })] },
    { observed: 1, records: [record({ name: " a" })] },
    { observed: 1, records: [record({ name: "n".repeat(65) })] },
    { observed: 1, records: [record({ domain: "EXAMPLE.test" })] },
    { observed: 1, records: [record({ domain: ".example.test" })] },
    { observed: 1, records: [record({ domain: "example.test/private" })] },
    { observed: 1, records: [record({ seconds: 0 })] },
    { observed: 1, records: [record({ seconds: 34_560_001 })] },
    { observed: 1, records: [record({ effect: "session" })] },
    { observed: 1, records: [record({ notes: ["rejectedSize"] })] },
    { observed: 1, records: [record({ notes: ["notSecure", "notSecure"] })] },
    { observed: 1, records: [{ ...record(), notes: ["unknownNote"] }] },
    { observed: 1, records: [{ ...record(), status: "notApplicable" }] },
    { observed: 1, records: [{ ...record(), path: "/private" }] },
    { observed: 1, records: [{ ...record(), extra: "private-canary" }] },
    { observed: 1, records: [{ ...rejected, notes: ["rejectedSize", "notSecure"] }] },
    {
      observed: 24,
      records: Array.from({ length: 24 }, () =>
        record({ name: "n".repeat(64), domain: "d".repeat(30) }),
      ),
    },
  ]) {
    assert.equal(isCookieInventory(broken), false, JSON.stringify(broken).slice(0, 120));
  }
});

test("each cookie reads with its name, scope and lifetime in both languages", () => {
  for (const t of translators) {
    assert.equal(cookieName(record({ name: "" }), t), t("cookie.noName"));
    assert.equal(cookieName(record({ name: null }), t), t("cookie.nameWithheld"));
    assert.equal(cookieName(record(), t), "__Host-sid");
    assert.equal(cookieScope(record(), t), t("cookie.hostOnly"));
    // A domain containing a replacement pattern stays literal.
    const scope = cookieScope(record({ domain: "$&.example.test", path: "specific" }), t);
    assert.ok(scope.startsWith("$&.example.test"), scope);
    assert.ok(cookieLifetime(record(), t).startsWith("2592000\u{a0}s (30\u{a0}d)"));
    assert.equal(cookieLifetime(record({ effect: "removal" }), t), t("cookie.removal"));
    assert.equal(cookieLifetime(record({ effect: "session" }), t), t("cookie.session"));
    assert.deepEqual(
      cookieRows({ observed: 3, records: [record()] }, t).map((row) => row.value),
      ["3", "2"],
    );
  }
});

test("every cookie detail, note and state has text in both languages", () => {
  const details = [
    "cookies",
    "cookiesNone",
    "cookiesNotRecorded",
    "cookiesRejected",
    "cookiesUnencrypted",
    "cookiesReview",
    "cookiesRemoval",
  ];
  for (const dictionary of [en, pl] as Record<string, string>[]) {
    for (const key of [
      ...details.flatMap((d) => [`detail.${d}`, `observed.${d}`]),
      ...cookieNotes.map((note) => `cookie.${note}`),
      "guidance.cookies",
      "guidance.cookiesNone",
      "guidance.cookiesNotRecorded",
      "guidance.cookiesRejected",
      "guidance.cookiesUnencrypted",
      "guidance.cookiesReview",
    ])
      assert.ok(Object.hasOwn(dictionary, key), key);
  }
  const finding = {
    id: "cookies",
    status: "warning" as const,
    titleKey: "check.cookies",
    detailKey: "detail.cookiesRejected",
    guidanceKey: "guidance.cookiesRejected",
  };
  assert.equal(settingState(finding, null), "state.present");
  assert.equal(settingState({ ...finding, detailKey: "detail.cookiesNone" }, null), "state.absent");
  assert.equal(
    settingState({ ...finding, detailKey: "detail.cookiesNotRecorded" }, null),
    "state.skipped",
  );
  const t = translators[0]!;
  const settings: ObservedSettings = {
    hsts: null,
    nosniff: null,
    framing: null,
    cookies: { observed: 1, records: [record()] },
  };
  assert.deepEqual(
    settingRows("cookies", settings, t).map((row) => row.label),
    [t("cookie.fields")],
  );
});
