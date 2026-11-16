export function isTrustedTypesValues(values: unknown[]): values is string[] {
  if (values.length === 1 && values[0] === "value.cspTrustedTypesEmpty") return true;
  return (
    values.length > 0 &&
    values.length <= 2 &&
    new Set(values).size === values.length &&
    values.every(
      (value) => value === "value.cspTrustedTypesScript" || value === "value.cspTrustedTypesOther",
    )
  );
}

export function trustedTypesNotes(values: string[], reportOnly: boolean) {
  const script = values.includes("value.cspTrustedTypesScript");
  return {
    uses: [
      !script
        ? "csp.trustedTypesNoGroup"
        : reportOnly
          ? "csp.trustedTypesReported"
          : "csp.trustedTypesRequired",
    ],
    explanations: [
      ...(values.includes("value.cspTrustedTypesOther") ? ["csp.trustedTypesOther"] : []),
      ...(script ? ["csp.trustedTypesInput"] : []),
      "csp.trustedTypesSeparate",
      "csp.trustedTypesScope",
    ],
  };
}
