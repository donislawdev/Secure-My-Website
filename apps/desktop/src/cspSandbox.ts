import tokens from "../../../resources/csp-sandbox-tokens.json" with { type: "json" };

export function isSandboxValues(values: unknown[]): values is string[] {
  return (
    values.length > 0 &&
    values.length <= tokens.length + 1 &&
    new Set(values).size === values.length &&
    values.every(
      (key) =>
        tokens.some((t) => t.key === key) ||
        key === "value.sandboxUnrecognized" ||
        (key === "value.sandboxAllRestrictions" && values.length === 1),
    )
  );
}

export function sandboxNotes(values: string[], reportOnly: boolean) {
  const has = (key: string) => values.includes(key);
  if (reportOnly) return { uses: ["csp.sandboxIgnored"], explanations: ["csp.sandboxScope"] };
  const explanations = [
    "csp.sandboxScope",
    ...tokens.filter((t) => has(t.key)).map((t) => t.noteKey),
  ];
  if (has("value.sandboxTop") && has("value.sandboxTopActivation"))
    explanations.push("csp.sandboxNavigationRedundant");
  if (has("value.sandboxScripts") && has("value.sandboxSameOrigin"))
    explanations.push("csp.sandboxScriptsOrigin");
  if (has("value.sandboxUnrecognized")) return { uses: ["csp.sandboxUnknown"], explanations };
  const checks = [
    ["value.sandboxScripts", "csp.sandboxScriptsException", "csp.sandboxScriptsRestricted"],
    ["value.sandboxForms", "csp.sandboxFormsException", "csp.sandboxFormsRestricted"],
    ["value.sandboxSameOrigin", "csp.sandboxOriginException", "csp.sandboxOriginRestricted"],
    ["value.sandboxPopups", "csp.sandboxPopupsException", "csp.sandboxPopupsRestricted"],
    ["value.sandboxDownloads", "csp.sandboxDownloadsException", "csp.sandboxDownloadsRestricted"],
  ] as const;
  const uses: string[] = checks.map(([key, allowed, restricted]) =>
    has(key) ? allowed : restricted,
  );
  if (has("value.sandboxTop")) uses.push("csp.sandboxNavigation.exception");
  else if (has("value.sandboxTopActivation")) uses.push("csp.sandboxNavigation.activation");
  else uses.push("csp.sandboxNavigation.restricted");
  return { uses, explanations };
}
