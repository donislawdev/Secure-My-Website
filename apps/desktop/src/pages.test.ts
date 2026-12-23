import assert from "node:assert/strict";
import { test } from "node:test";
import { translator } from "./i18n.ts";
import { maxScanAddresses } from "./scan.ts";
import {
  isPageChoice,
  maxPagesPerSection,
  maxPagesShown,
  noteText,
  pageView,
  pagesError,
  pagesErrorText,
  sectionCountText,
  selectedAddresses,
  sourceText,
  suggestedSelection,
  summaryText,
  toggled,
  type PageChoice,
  type PageSection,
} from "./pages.ts";

const t = translator("en");

const indices = (section: PageSection) => section.shown.map((page) => page.index);

function page(path: string) {
  const address = `https://shop.test/${path}`;
  const first = path.split("/")[0];
  return { address, section: `https://shop.test/${first}`, level: path === "" ? 0 : 1 };
}

/** Pages in source order: two blog posts around the home page, then a shop page. */
const choice: PageChoice = {
  pages: [page("blog/a"), page(""), page("blog/b"), page("shop/caf%C3%A9")],
  suggested: [1, 0, 3],
  source: { key: "pages.sourceSite", values: { origin: "https://shop.test" } },
  notes: [{ key: "pages.noteColumnNamed", values: { name: "{number}", number: "2" } }],
  mayMissPages: false,
};

test("a page choice from the backend is accepted only in its known shape", () => {
  assert.ok(isPageChoice(choice));
  assert.ok(isPageChoice({ ...choice, fileName: "pages.csv" }));
  const broken: unknown[] = [
    { ...choice, suggested: [4] },
    { ...choice, suggested: [1, 1] },
    { ...choice, suggested: Array.from({ length: maxScanAddresses + 1 }, (_, i) => i) },
    { ...choice, source: { key: "pages.noteInvalid", values: {} } },
    { ...choice, notes: [{ key: "pages.unknownNote", values: {} }] },
    { ...choice, notes: [{ key: "pages.noteInvalid", values: { count: 3 } }] },
    { ...choice, pages: [{ ...page(""), address: "x".repeat(4097) }] },
    { ...choice, pages: [{ ...page(""), level: -1 }] },
    { ...choice, mayMissPages: "no" },
    { ...choice, fileName: 7 },
    null,
  ];
  for (const value of broken) assert.equal(isPageChoice(value), false, JSON.stringify(value));
});

test("texts of the result fill their values once and name the file", () => {
  // A column header that looks like a placeholder is shown as it is.
  assert.equal(noteText(choice.notes[0]!, t), 'Addresses read from column 2, "{number}".');
  assert.equal(sourceText(choice, t), "Found in the sitemaps of https://shop.test.");
  assert.equal(
    sourceText(
      { ...choice, source: { key: "pages.sourceCsvFile", values: {} }, fileName: "a.csv" },
      t,
    ),
    "Found in a CSV file, a.csv.",
  );
  assert.equal(summaryText(choice, t), "Pages found: 4. Sections: 3. Suggested for the scan: 3.");
});

test("only known error keys from the backend are shown, with their values", () => {
  assert.deepEqual(pagesError({ key: "pages.fileIndex", count: 3 }, "pages.fileRead"), {
    key: "pages.fileIndex",
    count: 3,
  });
  assert.deepEqual(pagesError("error.busy", "pages.fileRead"), { key: "error.busy" });
  assert.deepEqual(pagesError({ key: "pages.nothing" }, "pages.fileRead"), {
    key: "pages.fileRead",
  });
  assert.deepEqual(pagesError({ key: "report.title", count: 2 }, "error.worker"), {
    key: "error.worker",
  });
  assert.match(pagesErrorText({ key: "pages.fileIndex", count: 3 }, t), /index of 3 sitemaps/);
  const away = pagesError(
    { key: "pages.redirectsAway", address: "https://www.shop.test/" },
    "error.worker",
  );
  assert.match(pagesErrorText(away, t), /redirects to https:\/\/www\.shop\.test\//);
  const long = pagesError(
    { key: "pages.redirectsAway", address: "a".repeat(5000) },
    "error.worker",
  );
  assert.equal(long.address, undefined);
});

test("the list groups pages by section and the filter also reads decoded addresses", () => {
  const all = pageView(choice, "");
  assert.deepEqual(
    all.sections.map((section) => [section.name, indices(section)]),
    [
      ["https://shop.test/blog", [0, 2]],
      ["https://shop.test/", [1]],
      ["https://shop.test/shop", [3]],
    ],
  );
  assert.deepEqual(all.sections[1]!.shown, [
    { index: 1, address: "https://shop.test/", suggested: true },
  ]);
  assert.equal(all.sections[0]!.shown[1]!.suggested, false);
  assert.equal(all.matches, 4);
  const decoded = pageView(choice, " CAFÉ ");
  assert.deepEqual(decoded.sections.map(indices), [[3]]);
  const blog = pageView(choice, "blog/b").sections[0]!;
  assert.deepEqual([blog.matches, blog.total], [1, 2]);
  assert.equal(sectionCountText(blog, t), "Matching: 1 of 2");
  assert.equal(sectionCountText(all.sections[0]!, t), "Pages: 2");
  assert.equal(pageView(choice, "nothing").sections.length, 0);
  // The next result is filtered by its own addresses.
  const next = { ...choice, pages: [page("shop/caf%C3%A9"), page("blog/b")], suggested: [] };
  assert.deepEqual(pageView(next, "café").sections.map(indices), [[0]]);
  assert.deepEqual(pageView(next, "blog/b").sections.map(indices), [[1]]);
});

test("the list draws a bounded number of pages and counts the rest", () => {
  const pages = Array.from({ length: 3 * maxPagesPerSection }, (_, n) => page(`a/${n}`));
  for (let n = 0; n < 2 * maxPagesShown; n++) pages.push(page(`flat-${n}`));
  const view = pageView({ ...choice, pages, suggested: [] }, "");
  const [first, ...others] = view.sections;
  assert.equal(first!.matches, 3 * maxPagesPerSection);
  assert.equal(first!.shown.length, maxPagesPerSection);
  assert.equal(first!.more, 2 * maxPagesPerSection);
  const drawn = view.sections.reduce((sum, section) => sum + section.shown.length, 0);
  assert.equal(drawn, maxPagesShown);
  assert.equal(others.length, maxPagesShown - maxPagesPerSection);
  assert.equal(view.inOtherSections, 2 * maxPagesShown - others.length);
  assert.equal(view.matches, pages.length);
});

test("a selection starts with the suggestion, stops at the scan limit and keeps list order", () => {
  const selection = suggestedSelection(choice);
  assert.deepEqual([...selection], [1, 0, 3]);
  assert.deepEqual(selectedAddresses(choice, selection), [
    "https://shop.test/blog/a",
    "https://shop.test/",
    "https://shop.test/shop/caf%C3%A9",
  ]);
  const withB = toggled(selection, 2, true);
  assert.deepEqual(selectedAddresses(choice, withB).slice(0, 2), [
    "https://shop.test/blog/a",
    "https://shop.test/blog/b",
  ]);
  assert.equal(toggled(withB, 2, true), withB);
  assert.equal(toggled(withB, 0, false).has(0), false);
  let full = new Set<number>();
  for (let index = 0; index < maxScanAddresses; index++) full = new Set(toggled(full, index, true));
  assert.equal(full.size, maxScanAddresses);
  assert.equal(toggled(full, maxScanAddresses, true), full);
});
