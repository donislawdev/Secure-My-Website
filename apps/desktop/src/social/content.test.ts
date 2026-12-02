/*
 * The social preview is a picture that someone has to draw and upload again
 * whenever the program changes what it shows. This test is how that change gets
 * noticed: .github/social-preview/says.txt holds every text on the picture and a
 * fingerprint of what decides its look, and the test fails as soon as either
 * differs from the program. Run it with UPDATE_SOCIAL_PREVIEW=1 to rewrite the
 * file, then draw and upload the picture (.github/social-preview/README.md).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { translator } from "../i18n.ts";
import type { Report } from "../model.ts";
import { exampleReport, socialPreview, socialPreviewText } from "./content.ts";

const root = new URL("../../../../", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), "utf8").replace(/\r\n/g, "\n");

/** Stylesheets of the card, whose named values decide its colours and sizes. */
const cardSheets = [
  "apps/desktop/src/social/social-preview.css",
  "apps/desktop/src/shell/brand.css",
  "apps/desktop/src/audit/status.css",
  "resources/status.css",
];

/** Files that change the picture without changing a word on it. */
const cardFiles = [
  "apps/desktop/src/social/SocialPreview.tsx",
  "apps/desktop/src/theme/fonts.css",
  "resources/brand-mark.svg",
  "resources/status-marks.json",
  ...cardSheets,
];

/**
 * The first declaration of each custom property in the token files: the window's
 * own, dark values.
 */
function declarations(): Map<string, string> {
  const css = ["resources/palette.css", "resources/tokens.css", "resources/social-tokens.css"]
    .map(read)
    .join("\n");
  const found = new Map<string, string>();
  for (const [, name, value] of css
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g))
    if (!found.has(name!)) found.set(name!, value!.replace(/\s+/g, " ").trim());
  return found;
}

/** Every named value the card's stylesheets reach, followed through the values that name others. */
function cardTokens(sheets: readonly string[], tokens: Map<string, string>): string[] {
  const names = sheets.flatMap((css) => [...css.matchAll(/var\((--[\w-]+)/g)].map((m) => m[1]!));
  const seen = new Map<string, string>();
  while (names.length > 0) {
    const name = names.pop()!;
    if (seen.has(name) || !tokens.has(name)) continue;
    const value = tokens.get(name)!;
    seen.set(name, value);
    names.push(...[...value.matchAll(/var\((--[\w-]+)/g)].map((m) => m[1]!));
  }
  return [...seen]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, value]) => `${name}: ${value}`);
}

function digest(text: string): string {
  return createHash("sha256").update(text).digest("hex").slice(0, 16);
}

/** says.txt: the words of the card, then what decides its look. */
function says(report: Report): string {
  const tokens = declarations();
  return [
    "# Every text drawn on social-preview.png, one to a line, in the order drawn, then",
    "# fingerprints of the values and files that decide how it looks. Written by",
    "# apps/desktop/src/social/content.test.ts with UPDATE_SOCIAL_PREVIEW=1. When this",
    "# file changes, draw the picture again and upload it (README.md here).",
    ...socialPreviewText(socialPreview(report, translator("en"))),
    "# look",
    `named values ${digest(cardTokens(cardSheets.map(read), tokens).join("\n"))}`,
    ...cardFiles.map((path) => `${path} ${digest(read(path))}`),
    "",
  ].join("\n");
}

test("the social preview says what the program says today", () => {
  const path = new URL(".github/social-preview/says.txt", root);
  const current = says(exampleReport);
  if (process.env.UPDATE_SOCIAL_PREVIEW) {
    writeFileSync(path, current);
    return;
  }
  assert.equal(
    read(".github/social-preview/says.txt"),
    current,
    "The social preview is out of date. Run the test with UPDATE_SOCIAL_PREVIEW=1, then draw and upload the picture as .github/social-preview/README.md says.",
  );
});

test("a change the card shows changes says.txt", () => {
  // Canary: another verdict of the engine and another colour must each fail the test above.
  const passed: Report = {
    ...exampleReport,
    findings: exampleReport.findings.map((finding) => ({ ...finding, status: "pass" as const })),
  };
  assert.notEqual(says(passed), says(exampleReport));
  const tokens = declarations();
  const sheets = cardSheets.map(read);
  const recoloured = new Map(tokens).set("--color-accent-ink", "#ff0000");
  assert.notEqual(cardTokens(sheets, recoloured).join("\n"), cardTokens(sheets, tokens).join("\n"));
  assert.ok(cardTokens(sheets, tokens).some((line) => line.startsWith("--social-width:")));
});
