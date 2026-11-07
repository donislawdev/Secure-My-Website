const features = ["camera", "microphone", "geolocation"] as const;
const labels = {
  undeclared: "value.undeclared",
  empty: "value.emptyAllowlist",
  selfOnly: "value.selfOnly",
  anyOrigin: "value.anyOrigin",
  unassessed: "value.unassessed",
};

interface SourceList {
  includesSelf: boolean;
  origins: string[];
  unrecognized: boolean;
}

type Scope = keyof typeof labels | { sources: SourceList };
export type Permissions = Record<(typeof features)[number], Scope>;

const policyStates = {
  missing: "permissions.headerMissing",
  invalid: "permissions.headerInvalid",
  limited: "permissions.headerLimited",
};
type PermissionPolicy = keyof typeof policyStates | { parsed: Permissions };
export interface PermissionPolicies {
  enforced: PermissionPolicy;
  reportOnly: PermissionPolicy;
}

export function isPermissionPolicies(value: unknown): value is PermissionPolicies {
  if (!record(value)) return false;
  return [value.enforced, value.reportOnly].every((policy) =>
    typeof policy === "string"
      ? Object.hasOwn(policyStates, policy)
      : record(policy) && isPermissions(policy.parsed),
  );
}

function policyRows(policy: PermissionPolicy, t: (key: string) => string, compact: boolean) {
  const value =
    typeof policy === "string" ? t(policyStates[policy]) : t("permissions.headerParsed");
  const header = { key: "permissions.header", label: t("permissions.header"), value };
  if (typeof policy === "string") return [header];
  return [header, ...permissionRows(policy.parsed, t, compact, true)];
}

export function permissionPolicyTable(
  settings: PermissionPolicies,
  t: (key: string) => string,
  compact: boolean,
) {
  const enforced = policyRows(settings.enforced, t, compact);
  const reported = policyRows(settings.reportOnly, t, compact);
  const labels = enforced.length >= reported.length ? enforced : reported;
  return labels.map((row, index) => ({
    key: row.key,
    label: row.label,
    enforced: (enforced[index] ?? enforced[0]!).value,
    reportOnly: (reported[index] ?? reported[0]!).value,
  }));
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCanonicalSource(value: string) {
  const match = /^(https?:\/\/)(\*\.)?([a-z0-9.:[\]-]+)$/.exec(value);
  if (!match) return false;
  try {
    const origin = match[1] + match[3]!;
    const url = new URL(origin);
    if (url.origin !== origin || match[0] !== value) return false;
    const host = url.hostname;
    if (host.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return !match[2];
    const domain = host.replace(/\.$/, "");
    return (
      domain.length <= 253 &&
      domain
        .split(".")
        .every(
          (label) =>
            label.length > 0 &&
            label.length <= 63 &&
            !label.startsWith("-") &&
            !label.endsWith("-"),
        )
    );
  } catch {
    return false;
  }
}

export function isPermissions(value: unknown): value is Permissions {
  if (!record(value)) return false;
  let remaining = 4096;
  return features.every((name) => {
    const scope = value[name];
    if (typeof scope === "string") return Object.hasOwn(labels, scope);
    if (!record(scope) || !record(scope.sources)) return false;
    const { includesSelf, origins, unrecognized } = scope.sources;
    return (
      typeof includesSelf === "boolean" &&
      typeof unrecognized === "boolean" &&
      Array.isArray(origins) &&
      (origins.length > 0 || (includesSelf && unrecognized)) &&
      origins.every((origin: unknown) => {
        if (typeof origin !== "string") return false;
        remaining -= origin.length;
        return remaining >= 0 && isCanonicalSource(origin);
      }) &&
      new Set(origins).size === origins.length
    );
  });
}

export function permissionRows(
  settings: Permissions,
  t: (key: string) => string,
  compact: boolean,
  neutral = false,
) {
  return features.map((name) => {
    const key = `fact.permissions.${name}`;
    const scope = settings[name];
    if (typeof scope === "string")
      return {
        key,
        label: t(key),
        value: t(neutral && scope === "empty" ? "permissions.empty" : labels[scope]),
      };
    const { includesSelf, origins, unrecognized } = scope.sources;
    const values = includesSelf ? [t("permissions.self")] : [];
    if (compact && origins.length > 2) {
      values.push(t("permissions.originCount").replace("{count}", String(origins.length)));
    } else {
      values.push(...origins);
    }
    if (unrecognized) values.push(t("permissions.unrecognized"));
    return { key, label: t(key), value: values.join(compact ? ", " : "\n") };
  });
}
