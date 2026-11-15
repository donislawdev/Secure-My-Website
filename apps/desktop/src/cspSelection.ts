import contexts from "../../../resources/csp-source-contexts.json" with { type: "json" };

// Select source lists from recorded declarations. No browser permissions are inferred.
export function cspSourceNotes(directives: Record<string, string[]>, t: (key: string) => string) {
  const groups: { name: string | undefined; fallback: boolean; labels: string[] }[] = [];
  const inlineGroups = new Map<string, { labels: string[]; attributes: boolean }>();
  const strictDynamicGroups = new Map<string, string[]>();
  let compilationSource: string | undefined;
  const assessments: { labelKey: string; value: string }[] = [];
  const hashGroups = new Map<
    string,
    { labels: string[]; noHash: boolean; broadLabels: string[] }
  >();
  for (const context of contexts) {
    const index = context.chain.findIndex((name) => Object.hasOwn(directives, name));
    const name = context.chain[index];
    const fallback = index > 0;
    if (context.urlAssessment) {
      const { labelKey, missingKey } = context.urlAssessment;
      assessments.push({
        labelKey,
        value:
          name === undefined
            ? t(missingKey)
            : t("csp.urlSelected")
                .replace("{assessment}", t(urlAssessmentKey(directives[name]!)))
                .replace("{name}", name),
      });
    }
    if (context.compilation) compilationSource = name;
    if (name !== undefined && context.inlineAttribute) {
      const values = directives[name]!;
      if (values.includes("value.cspUnsafeHashes")) {
        const hasHash = values.includes("value.cspHash");
        const group = hashGroups.get(name) ?? { labels: [], noHash: !hasHash, broadLabels: [] };
        group.labels.push(context.labelKey);
        // Script strict-dynamic rules do not override unsafe-inline for styles.
        const inlineOverridden =
          hasHash ||
          values.includes("value.cspNonce") ||
          (context.strictDynamicNoteKey !== undefined && values.includes("value.cspStrictDynamic"));
        if (values.includes("value.cspInline") && !inlineOverridden)
          group.broadLabels.push(context.labelKey);
        hashGroups.set(name, group);
      }
    }
    if (name !== undefined && context.strictDynamicNoteKey) {
      const values = directives[name]!;
      // The keyword also affects lists without a recognized nonce or hash.
      if (values.includes("value.cspStrictDynamic")) {
        const keys = strictDynamicGroups.get(name) ?? [];
        keys.push(context.strictDynamicNoteKey);
        if (!context.inlineAttribute) {
          keys.push("csp.strictDynamicTrust");
          if (!values.some((key) => key === "value.cspNonce" || key === "value.cspHash")) {
            keys.push("csp.strictDynamicNoSeed");
          }
        }
        strictDynamicGroups.set(name, keys);
      }
    }
    if (name !== undefined && context.inlineLabelKey) {
      const values = directives[name]!;
      // Grammar categories do not establish content matches or nonce/hash strength.
      if (
        values.includes("value.cspInline") &&
        values.some((key) => key === "value.cspNonce" || key === "value.cspHash")
      ) {
        const group = inlineGroups.get(name) ?? { labels: [], attributes: false };
        group.labels.push(context.inlineLabelKey);
        group.attributes ||= context.inlineAttribute === true;
        inlineGroups.set(name, group);
      }
    }
    const group = groups.find((g) => g.name === name && g.fallback === fallback);
    if (group) group.labels.push(context.labelKey);
    else groups.push({ name, fallback, labels: [context.labelKey] });
  }
  const uses = new Map<string, string[]>();
  const explanations = new Map<string, string[]>();
  const append = (name: string, ...lines: string[]) => {
    const entries = explanations.get(name) ?? [];
    entries.push(...lines);
    explanations.set(name, entries);
  };
  let absent: string | undefined;
  for (const { name, fallback, labels } of groups) {
    const names = labels.map(t).join(", ");
    if (name === undefined) absent = names;
    else
      uses.set(name, [
        ...(uses.get(name) ?? []),
        t(fallback ? "csp.sourceFallback" : "csp.sourceDirect").replace("{contexts}", names),
      ]);
  }
  for (const [name, { labels, attributes }] of inlineGroups) {
    append(
      name,
      t("csp.inlineOverride").replace("{contexts}", labels.map(t).join(", ")),
      ...(attributes ? [t("csp.inlineAttributes")] : []),
    );
  }
  for (const [name, keys] of strictDynamicGroups) {
    append(name, ...keys.map(t));
  }
  for (const [name, { labels, noHash, broadLabels }] of hashGroups) {
    const entries: [string, string[], boolean][] = [
      ["csp.unsafeHashesAttributes", labels, true],
      ["csp.unsafeHashesNoHash", labels, noHash],
      ["csp.unsafeHashesBroadInline", broadLabels, broadLabels.length > 0],
    ];
    for (const [key, contexts, show] of entries) {
      if (show) append(name, t(key).replace("{contexts}", contexts.map(t).join(", ")));
    }
  }
  for (const [name, values] of Object.entries(directives)) {
    const broad = values.includes("value.cspEval");
    const wasm = values.includes("value.cspWasmEval");
    if (!broad && !wasm) continue;
    const keys =
      name === compilationSource
        ? [
            broad ? "csp.evalBroad" : "csp.evalWasm",
            ...(broad && wasm ? ["csp.evalWasmRedundant"] : []),
            "csp.evalScope",
          ]
        : ["csp.evalNotSelected"];
    append(name, ...keys.map(t));
  }
  const notes = new Map<string, string>();
  for (const name of Object.keys(directives)) {
    const lines = [...(uses.get(name) ?? []), ...(explanations.get(name) ?? [])];
    if (lines.length) notes.set(name, "\n" + lines.join("\n"));
  }
  return { directives: notes, absent, uses, explanations, assessments };
}

// Classify recorded URL declarations conservatively, without matching a target URL.
function urlAssessmentKey(values: string[]): string {
  if (values.length === 1 && (values[0] === "value.emptyList" || values[0] === "value.cspNone"))
    return "csp.urlNoMatch";
  if (values.includes("value.otherExpressions")) return "csp.urlUnassessed";
  if (
    values.some(
      (key) =>
        key === "value.wildcard" ||
        key === "value.httpScheme" ||
        key === "value.httpsScheme" ||
        key === "value.dataScheme",
    )
  )
    return "csp.urlBroad";
  if (values.includes("value.cspHosts")) return "csp.urlListed";
  if (
    values.includes("value.cspSelf") &&
    values.every((key) => key === "value.cspSelf" || key === "value.cspNone")
  )
    return "csp.urlSelf";
  return "csp.urlUnassessed";
}
