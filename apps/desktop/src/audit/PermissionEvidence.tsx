import { permissionPolicyTable, type PermissionPolicies } from "../permissionSettings.ts";
import type { Translate } from "../i18n.ts";
import { DataTable } from "../ui/DataTable";

const columns = ["permissions.feature", "permissions.enforced", "permissions.reportOnly"];

/** Every listed browser feature with its enforced and Report-Only declarations. */
export function PermissionEvidence({
  settings,
  t,
}: Readonly<{
  settings: PermissionPolicies;
  t: Translate;
}>) {
  return (
    <DataTable
      caption={t("check.permissions")}
      columns={columns.map((key) => ({ label: t(key) }))}
      rows={permissionPolicyTable(settings, t, false).map((row) => ({
        key: row.key,
        label: <code>{row.label}</code>,
        cells: [row.enforced, row.reportOnly],
      }))}
    />
  );
}
