/*
 * Guards for the window's look. Narrow on purpose: they look at design values,
 * text and resource keys, not at layout quality.
 *
 * What they do NOT catch: a value assembled in code (calc of a named value by a
 * number), a named value used for the wrong role, English text in a JSX text node
 * that spans several lines, and keys built at run time beyond the sets listed in
 * the dynamic-key test. The rendered window is still checked by eye in the
 * component catalogue (--component-catalog).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import en from "../../../resources/en.json" with { type: "json" };
import pl from "../../../resources/pl.json" with { type: "json" };
import { checkIds } from "./checks.ts";
import { statuses } from "./model.ts";
import { cookieNotes, sameSiteKeys } from "./cookies.ts";
import { languages } from "./i18n.ts";
import { reportFormats } from "./exportFormats.ts";
import { comparisonText } from "./comparisonSides.ts";

const source = fileURLToPath(new URL(".", import.meta.url));

function files(directory: string, extension: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return files(path, extension);
    return entry.name.endsWith(extension) ? [path] : [];
  });
}

const designProperties = /^(font-weight|line-height|z-index|opacity)$/;

/** Literal design values in a stylesheet: colours, lengths, durations and bare numbers. */
export function stylesheetViolations(css: string): string[] {
  const found: string[] = [];
  const text = css.replace(/\/\*[\s\S]*?\*\//g, "");
  for (const match of text.matchAll(/#[0-9a-fA-F]{3,8}\b/g)) found.push(`colour ${match[0]}`);
  for (const match of text.matchAll(/\b(rgba?|hsla?|hwb|lab|lch|oklab|oklch)\(/g))
    found.push(`colour function ${match[0]}`);
  for (const match of text.matchAll(
    /(?<![\w-])-?\d*\.?\d+(px|rem|em|ex|ch|vh|vw|vmin|vmax|pt|pc|cm|mm|in|ms|s)\b/g,
  ))
    found.push(`literal ${match[0]}`);
  for (const declaration of text.split(/[;{}]/)) {
    const [property, value] = declaration.split(":").map((part) => part?.trim() ?? "");
    if (property && value && designProperties.test(property) && !/^(var\(|0$|1$)/.test(value))
      found.push(`literal ${property}: ${value}`);
  }
  return found;
}

/** Problems in a view file: inline styles, raw HTML, colours and English text nodes. */
export function viewViolations(tsx: string, allowText = false): string[] {
  const found: string[] = [];
  if (/\bstyle=\{/.test(tsx)) found.push("inline style");
  if (tsx.includes("dangerouslySetInnerHTML")) found.push("raw HTML");
  for (const match of tsx.matchAll(/#[0-9a-fA-F]{6}\b/g)) found.push(`colour ${match[0]}`);
  if (!allowText)
    for (const match of tsx.matchAll(/>([^<>{}=;()"]*[A-Za-z]{2,}[^<>{}=;()"]*)<\//g))
      found.push(`text "${match[1]!.trim()}"`);
  return found;
}

/** Resource keys written literally inside t(...) calls. */
export function literalKeys(tsx: string): string[] {
  const keys: string[] = [];
  for (const call of tsx.matchAll(/\bt\(([^()]*)\)/g))
    for (const key of call[1]!.matchAll(/"([a-zA-Z]+\.[A-Za-z0-9.]+)"/g)) keys.push(key[1]!);
  return keys;
}

test("the guards fail on planted violations", () => {
  assert.deepEqual(stylesheetViolations(".x { color: #ff0000; padding: 7px; z-index: 3; }"), [
    "colour #ff0000",
    "literal 7px",
    "literal z-index: 3",
  ]);
  assert.deepEqual(stylesheetViolations(".x { color: var(--color-ink); flex: 1 1 0; }"), []);
  assert.deepEqual(viewViolations('<p style={{ color: "red" }}>Hello world</p>'), [
    "inline style",
    'text "Hello world"',
  ]);
  assert.deepEqual(viewViolations('<p>{t("app.name")}</p>'), []);
  assert.deepEqual(literalKeys('t(open ? "checks.collapseAll" : "checks.expandAll")'), [
    "checks.collapseAll",
    "checks.expandAll",
  ]);
});

test("stylesheets take every design value from the tokens", () => {
  // tokens.css and palette.css hold the values, and fonts.css names the font files.
  const sheets = [
    ...files(source, ".css").filter((path) => !path.endsWith(join("theme", "fonts.css"))),
    fileURLToPath(new URL("../../../resources/report.css", import.meta.url)),
  ];
  assert.ok(sheets.length >= 12, "the guard must see the stylesheets");
  for (const path of sheets)
    assert.deepEqual(stylesheetViolations(readFileSync(path, "utf8")), [], relative(source, path));
});

test("views have no inline styles, raw HTML, colours or untranslated text", () => {
  const views = files(source, ".tsx");
  assert.ok(views.length >= 15, "the guard must see the views");
  for (const path of views) {
    // The catalogue is a developer view, so its section names are not product text.
    const catalogue = relative(source, path).startsWith("catalog");
    assert.deepEqual(
      viewViolations(readFileSync(path, "utf8"), catalogue),
      [],
      relative(source, path),
    );
  }
});

test("every resource key a view names exists in both languages", () => {
  const english: Record<string, string> = en;
  const polish: Record<string, string> = pl;
  const missing = files(source, ".tsx")
    .flatMap((path) => literalKeys(readFileSync(path, "utf8")).map((key) => [path, key] as const))
    .filter(([, key]) => !Object.hasOwn(english, key) || !Object.hasOwn(polish, key))
    .map(([path, key]) => `${relative(source, path)}: ${key}`);
  assert.deepEqual(missing, []);
  assert.ok(literalKeys(readFileSync(join(source, "App.tsx"), "utf8")).length > 0);
});

test("keys built at run time exist for every value they can take", () => {
  const english: Record<string, string> = en;
  const keys = [
    ...statuses.map((status) => `status.${status}`),
    ...checkIds.flatMap((id) => [`check.${id}`, `purpose.${id}`]),
    ...cookieNotes.map((note) => `cookie.${note}`),
    ...Object.values(sameSiteKeys),
    ...languages.map((language) => `language.${language}`),
    ...reportFormats.flatMap((format) => [`export.${format}`, `export.${format}Use`]),
    ...Object.values(comparisonText).flatMap((text) => Object.values(text)),
    ...["none", "bearer"].map((mode) => `auth.${mode}`),
  ];
  assert.deepEqual(
    keys.filter((key) => !Object.hasOwn(english, key)),
    [],
  );
});
