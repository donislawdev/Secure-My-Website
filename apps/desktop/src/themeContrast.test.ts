/*
 * Contrast of the colour pairs the window actually draws, computed from
 * resources/palette.css with the WCAG 2 formula: 4.5:1 for text, 3:1 for the edges
 * and marks that identify a control or a state.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const palette = readFileSync(
  fileURLToPath(new URL("../../../resources/palette.css", import.meta.url)),
  "utf8",
);
const lightStart = palette.indexOf('[data-document="report"]');
function parse(block: string): Map<string, string> {
  return new Map(
    [...block.matchAll(/--color-([a-z-]+):\s*(#[0-9a-f]{6});/g)].map((m) => [m[1]!, m[2]!]),
  );
}
/** The window's dark palette, and the light one the HTML report uses on light systems and paper. */
const schemes = {
  dark: parse(palette.slice(0, lightStart)),
  light: parse(palette.slice(lightStart)),
};
let colours = schemes.dark;

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const v = parseInt(hex.slice(i, i + 2), 16) / 255;
    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

export function contrast(one: string, two: string): number {
  const [a, b] = [luminance(one), luminance(two)].sort((x, y) => y - x);
  return (a! + 0.05) / (b! + 0.05);
}

function colour(name: string): string {
  const value = colours.get(name);
  assert.ok(value, `token --color-${name} is missing`);
  return value;
}

function check(foreground: string, backgrounds: string[], minimum: number) {
  for (const background of backgrounds) {
    const ratio = contrast(colour(foreground), colour(background));
    assert.ok(ratio >= minimum, `${foreground} on ${background}: ${ratio.toFixed(2)} < ${minimum}`);
  }
}

test("the contrast formula fails a pair below the threshold", () => {
  assert.deepEqual([...schemes.dark.keys()].sort(), [...schemes.light.keys()].sort());
  assert.equal(contrast("#000000", "#ffffff").toFixed(1), "21.0");
  assert.ok(contrast("#777777", "#888888") < 3);
});

function both(name: string, body: () => void) {
  test(name, () => {
    for (const scheme of ["dark", "light"] as const) {
      colours = schemes[scheme];
      assert.ok(colours.size >= 35, `${scheme} palette must be parsed`);
      body();
    }
  });
}

both("text colours are readable on every surface they are drawn on", () => {
  const surfaces = ["sunken", "page", "surface", "raised", "hovered"];
  check("ink", [...surfaces, "selection"], 4.5);
  check("ink-muted", surfaces, 4.5);
  check("ink-faint", ["sunken", "page", "surface", "raised"], 4.5);
  check("accent-ink", ["sunken", "page", "surface", "raised", "accent-tint"], 4.5);
  for (const status of ["pass", "warning", "review", "info", "not-applicable", "error"])
    check(status, ["sunken", "page", "surface", "raised"], 4.5);
  check("error", ["error-tint"], 4.5);
  check("warning", ["warning-tint"], 4.5);
  check("ink", ["warning-tint", "error-tint"], 4.5);
  check("on-accent", ["accent", "accent-hovered", "accent-pressed"], 4.5);
});

both("controls, focus and status marks stand out from what is around them", () => {
  check("edge-control", ["sunken", "surface"], 3);
  check("focus", ["sunken", "page", "surface", "raised"], 3);
  check("accent", ["page", "surface"], 3);
  for (const status of ["pass", "warning", "review"]) check("ink-on-status", [status], 3);
});

both("disabled text stays below the reading threshold, so it never looks active", () => {
  assert.ok(contrast(colour("ink-disabled"), colour("surface")) < 4.5);
});
