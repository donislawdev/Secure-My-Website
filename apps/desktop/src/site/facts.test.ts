/*
 * The website in web/ shows what the program says about itself, and never a copy
 * written by hand: the example result on its home page, the checks in the order the
 * program runs them, and the limits it names. This test writes them to
 * web/data/facts/program.json and fails as soon as the file differs from the
 * program. Run it with UPDATE_SITE_FACTS=1 to write the file again, then look at
 * the site's diff (web/README.md). The texts of the program are not copied here:
 * the site reads resources/en.json and resources/pl.json directly.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync, writeFileSync } from "node:fs";
import { languages, translator } from "../i18n.ts";
import { checkIds } from "../checks.ts";
import { type Report } from "../model.ts";
import { maxScanAddresses } from "../scan.ts";
import { reportFormats } from "../exportFormats.ts";
import {
  EXPOSED_FILES,
  MAX_FOLDERS,
  MAX_LISTING_FOLDERS,
  MAX_OWN_PATHS,
  MAX_SOURCE_MAPS,
  MISSING_PAGE,
} from "../exposedFiles/list.ts";
import { exampleReport, socialPreview } from "../social/content.ts";

const root = new URL("../../../../", import.meta.url);
const factsPath = "web/data/facts/program.json";

/** What the site reads about the program, the example in every language the program speaks. */
function siteFacts(report: Report) {
  return {
    checks: checkIds,
    maxScanAddresses,
    reportFormats,
    exposedFiles: EXPOSED_FILES.map((file) => file.path),
    exposedFilesMissingPage: MISSING_PAGE,
    exposedFilesMaxFolders: MAX_FOLDERS,
    exposedFilesMaxListingFolders: MAX_LISTING_FOLDERS,
    exposedFilesMaxSourceMaps: MAX_SOURCE_MAPS,
    exposedFilesMaxOwnPaths: MAX_OWN_PATHS,
    example: Object.fromEntries(
      languages.map((language) => [language, socialPreview(report, translator(language))]),
    ),
  };
}

function written(report: Report): string {
  return `${JSON.stringify(siteFacts(report), null, 2)}\n`;
}

test("the website's facts are what the program says today", () => {
  const current = written(exampleReport);
  if (process.env.UPDATE_SITE_FACTS) {
    writeFileSync(new URL(factsPath, root), current);
    return;
  }
  assert.equal(
    readFileSync(new URL(factsPath, root), "utf8").replace(/\r\n/g, "\n"),
    current,
    `${factsPath} is out of date. Run the test with UPDATE_SITE_FACTS=1, then look at the site's diff as web/README.md says.`,
  );
});

test("a change the site shows changes its facts", () => {
  // Canary: another verdict of the engine must fail the test above, and every
  // language must have an example of its own rather than an English copy.
  const passed: Report = {
    ...exampleReport,
    findings: exampleReport.findings.map((finding) => ({ ...finding, status: "pass" as const })),
  };
  assert.notEqual(written(passed), written(exampleReport));
  const facts = siteFacts(exampleReport);
  assert.deepEqual(Object.keys(facts.example), [...languages]);
  assert.notEqual(facts.example.pl!.headline[0], facts.example.en!.headline[0]);
});
