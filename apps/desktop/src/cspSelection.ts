import contexts from "../../../resources/csp-source-contexts.json" with { type: "json" };
import type { Translate } from "./i18n.ts";

type Directives = Record<string, string[]>;

/** One use of sources, such as images, and the directive that decides about it. */
interface Selection {
  context: (typeof contexts)[number];
  name: string | undefined;
  /** The directive is a more general one, because the page does not send the specific one. */
  fallback: boolean;
  /** The values of the directive, empty without one. */
  values: string[];
}

function selectionOf(context: Selection["context"], directives: Directives): Selection {
  const index = context.chain.findIndex((name) => Object.hasOwn(directives, name));
  const name = context.chain[index];
  return {
    context,
    name,
    fallback: index > 0,
    values: name === undefined ? [] : directives[name]!,
  };
}

const hasSeed = (values: string[]) =>
  values.includes("value.cspNonce") || values.includes("value.cspHash");

/** The selections that `matches` accepts, together for each directive. */
function byDirective(selections: Selection[], matches: (selection: Selection) => boolean) {
  const groups = new Map<string, Selection[]>();
  for (const selection of selections) {
    if (selection.name === undefined || !matches(selection)) continue;
    groups.set(selection.name, [...(groups.get(selection.name) ?? []), selection]);
  }
  return groups;
}

/** Lines of text for each directive, in the order they were added. */
type Lines = Map<string, string[]>;

function addLines(lines: Lines, name: string, added: string[]) {
  lines.set(name, [...(lines.get(name) ?? []), ...added]);
}

const withContexts = (key: string, labels: string[], t: Translate) =>
  t(key).replace("{contexts}", labels.map(t).join(", "));

/** What each directive decides about, and what no directive does. */
function usesOf(selections: Selection[], t: Translate) {
  const groups: { name: string | undefined; fallback: boolean; labels: string[] }[] = [];
  for (const { context, name, fallback } of selections) {
    const group = groups.find((g) => g.name === name && g.fallback === fallback);
    if (group) group.labels.push(context.labelKey);
    else groups.push({ name, fallback, labels: [context.labelKey] });
  }
  const uses: Lines = new Map();
  let absent: string | undefined;
  for (const { name, fallback, labels } of groups) {
    if (name === undefined) absent = labels.map(t).join(", ");
    else
      addLines(uses, name, [
        withContexts(fallback ? "csp.sourceFallback" : "csp.sourceDirect", labels, t),
      ]);
  }
  return { uses, absent };
}

/** Where a nonce or a hash makes browsers ignore unsafe-inline. */
function addInlineNotes(lines: Lines, selections: Selection[], t: Translate) {
  // Grammar categories do not establish content matches or nonce/hash strength.
  const groups = byDirective(
    selections,
    ({ context, values }) =>
      context.inlineLabelKey !== undefined && values.includes("value.cspInline") && hasSeed(values),
  );
  for (const [name, group] of groups) {
    const labels = group.map(({ context }) => context.inlineLabelKey!);
    const attributes = group.some(({ context }) => context.inlineAttribute === true);
    addLines(lines, name, [
      withContexts("csp.inlineOverride", labels, t),
      ...(attributes ? [t("csp.inlineAttributes")] : []),
    ]);
  }
}

function strictDynamicKeys({ context, values }: Selection) {
  const keys = [context.strictDynamicNoteKey!];
  if (!context.inlineAttribute) {
    keys.push("csp.strictDynamicTrust");
    if (!hasSeed(values)) keys.push("csp.strictDynamicNoSeed");
  }
  return keys;
}

function addStrictDynamicNotes(lines: Lines, selections: Selection[], t: Translate) {
  // The keyword also affects lists without a recognized nonce or hash.
  const groups = byDirective(
    selections,
    ({ context, values }) =>
      context.strictDynamicNoteKey !== undefined && values.includes("value.cspStrictDynamic"),
  );
  for (const [name, group] of groups)
    addLines(lines, name, group.flatMap(strictDynamicKeys).map(t));
}

/** Whether unsafe-inline still lets every handler or style attribute run. */
function isBroadInline({ context, values }: Selection) {
  // Script strict-dynamic rules do not override unsafe-inline for styles.
  const overridden =
    hasSeed(values) ||
    (context.strictDynamicNoteKey !== undefined && values.includes("value.cspStrictDynamic"));
  return values.includes("value.cspInline") && !overridden;
}

function addUnsafeHashesNotes(lines: Lines, selections: Selection[], t: Translate) {
  const groups = byDirective(
    selections,
    ({ context, values }) =>
      context.inlineAttribute === true && values.includes("value.cspUnsafeHashes"),
  );
  for (const [name, group] of groups) {
    const labels = group.map(({ context }) => context.labelKey);
    const broad = group.filter(isBroadInline).map(({ context }) => context.labelKey);
    const noHash = group.every(({ values }) => !values.includes("value.cspHash"));
    addLines(lines, name, [
      withContexts("csp.unsafeHashesAttributes", labels, t),
      ...(noHash ? [withContexts("csp.unsafeHashesNoHash", labels, t)] : []),
      ...(broad.length > 0 ? [withContexts("csp.unsafeHashesBroadInline", broad, t)] : []),
    ]);
  }
}

function evalKeys(broad: boolean, wasm: boolean) {
  if (!broad) return ["csp.evalWasm", "csp.evalScope"];
  return ["csp.evalBroad", ...(wasm ? ["csp.evalWasmRedundant"] : []), "csp.evalScope"];
}

/** What unsafe-eval and wasm-unsafe-eval allow, in the directive that decides about them. */
function addEvalNotes(lines: Lines, selections: Selection[], directives: Directives, t: Translate) {
  const deciding = selections.find(({ context }) => context.compilation)?.name;
  for (const [name, values] of Object.entries(directives)) {
    const broad = values.includes("value.cspEval");
    const wasm = values.includes("value.cspWasmEval");
    if (!broad && !wasm) continue;
    const keys = name === deciding ? evalKeys(broad, wasm) : ["csp.evalNotSelected"];
    addLines(lines, name, keys.map(t));
  }
}

function assessmentsOf(selections: Selection[], t: Translate) {
  return selections.flatMap(({ context, name, values }) => {
    if (!context.urlAssessment) return [];
    const { labelKey, missingKey } = context.urlAssessment;
    const value =
      name === undefined
        ? t(missingKey)
        : t("csp.urlSelected")
            .replace("{assessment}", t(urlAssessmentKey(values)))
            .replace("{name}", name);
    return [{ labelKey, value }];
  });
}

// Select source lists from recorded declarations. No browser permissions are inferred.
export function cspSourceNotes(directives: Directives, t: Translate) {
  const selections = contexts.map((context) => selectionOf(context, directives));
  const { uses, absent } = usesOf(selections, t);
  const explanations: Lines = new Map();
  addInlineNotes(explanations, selections, t);
  addStrictDynamicNotes(explanations, selections, t);
  addUnsafeHashesNotes(explanations, selections, t);
  addEvalNotes(explanations, selections, directives, t);
  const notes = new Map<string, string>();
  for (const name of Object.keys(directives)) {
    const lines = [...(uses.get(name) ?? []), ...(explanations.get(name) ?? [])];
    if (lines.length) notes.set(name, "\n" + lines.join("\n"));
  }
  return {
    directives: notes,
    absent,
    uses,
    explanations,
    assessments: assessmentsOf(selections, t),
  };
}

const broadSources = new Set([
  "value.wildcard",
  "value.httpScheme",
  "value.httpsScheme",
  "value.dataScheme",
]);

// Classify recorded URL declarations conservatively, without matching a target URL.
function urlAssessmentKey(values: string[]): string {
  if (values.length === 1 && (values[0] === "value.emptyList" || values[0] === "value.cspNone"))
    return "csp.urlNoMatch";
  if (values.includes("value.otherExpressions")) return "csp.urlUnassessed";
  if (values.some((key) => broadSources.has(key))) return "csp.urlBroad";
  if (values.includes("value.cspHosts")) return "csp.urlListed";
  if (
    values.includes("value.cspSelf") &&
    values.every((key) => key === "value.cspSelf" || key === "value.cspNone")
  )
    return "csp.urlSelf";
  return "csp.urlUnassessed";
}
