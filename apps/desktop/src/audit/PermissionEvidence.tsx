import { permissionPolicyTable, type PermissionPolicies } from "../permissionSettings.ts";
import type { Translate } from "../i18n.ts";
import "../ui/table.css";

/** Every listed browser feature with its enforced and Report-Only declarations. */
export function PermissionEvidence({
  settings,
  t,
}: {
  settings: PermissionPolicies;
  t: Translate;
}) {
  return (
    <div className="table-frame">
      <table className="table">
        <caption>{t("check.permissions")}</caption>
        <thead>
          <tr>
            {["permissions.feature", "permissions.enforced", "permissions.reportOnly"].map(
              (key) => (
                <th key={key} scope="col">
                  {t(key)}
                </th>
              ),
            )}
          </tr>
        </thead>
        <tbody>
          {permissionPolicyTable(settings, t, false).map((row) => (
            <tr key={row.key}>
              <th scope="row">
                <code>{row.label}</code>
              </th>
              <td>{row.enforced}</td>
              <td>{row.reportOnly}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
