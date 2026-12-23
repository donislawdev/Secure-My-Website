const keys = new Set([
  "value.cspPolicyNone",
  "value.cspPolicyWildcard",
  "value.cspPolicyDuplicates",
  "value.cspPolicyNames",
  "value.cspPolicyOther",
]);

export function isPolicyName(value: unknown): value is string {
  return typeof value === "string" && /^[a-zA-Z0-9#=_/@.%-]+$/.test(value);
}

export function isTrustedPolicyValues(values: unknown[], names: unknown): values is string[] {
  if (values.includes("value.cspPolicyNames") !== (names !== undefined)) return false;
  if (
    names !== undefined &&
    (!Array.isArray(names) ||
      names.length === 0 ||
      new Set(names).size !== names.length ||
      !names.every(isPolicyName))
  )
    return false;
  return (
    (values.length === 1 && values[0] === "value.cspPolicyEmpty") ||
    (values.length > 0 &&
      values.length <= keys.size &&
      new Set(values).size === values.length &&
      values.every((v) => typeof v === "string" && keys.has(v)))
  );
}

export function trustedPolicyNotes(values: string[], names: string[], reportOnly: boolean) {
  const wildcard = values.includes("value.cspPolicyWildcard");
  const listed = names.length ? "csp.policyListedNames" : "csp.policyNoNames";
  return {
    uses: [
      wildcard ? "csp.policyAnyName" : listed,
      values.includes("value.cspPolicyDuplicates") ? "csp.policyDuplicates" : "csp.policyUnique",
      ...(reportOnly ? ["csp.policyReportOnly"] : []),
    ],
    explanations: [
      ...(values.includes("value.cspPolicyNone") && values.length > 1
        ? ["csp.policyNoneMixed"]
        : []),
      ...(values.includes("value.cspPolicyOther") ? ["csp.policyOther"] : []),
      ...(wildcard || names.includes("default") ? ["csp.policyDefault"] : []),
      "csp.policyCreation",
      "csp.policyScope",
    ],
  };
}
