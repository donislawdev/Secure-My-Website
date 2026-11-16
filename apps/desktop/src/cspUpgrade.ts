export function isUpgradeValues(values: unknown[]): values is string[] {
  return (
    values.length === 1 &&
    (values[0] === "value.cspUpgrade" || values[0] === "value.cspUpgradeArguments")
  );
}

export function upgradeNotes(values: string[], reportOnly: boolean) {
  const argumentsPresent = values.includes("value.cspUpgradeArguments");
  return {
    uses: [
      reportOnly
        ? "csp.upgradeIgnored"
        : argumentsPresent
          ? "csp.upgradeReview"
          : "csp.upgradeRequested",
    ],
    explanations: [
      ...(argumentsPresent ? ["csp.upgradeArguments"] : []),
      ...(!reportOnly ? ["csp.upgradeTransport", "csp.upgradeFailure"] : []),
      "csp.upgradeHsts",
      "csp.upgradeScope",
    ],
  };
}
