import {
  hiddenPermissionFeatures,
  permissionPolicyTable,
  type PermissionPolicies,
} from "./permissionSettings.ts";

export function PermissionPolicyTable({
  settings,
  t,
  compact,
}: {
  settings: PermissionPolicies;
  t: (key: string) => string;
  compact: boolean;
}) {
  const hidden = compact ? hiddenPermissionFeatures(settings, t) : "";
  return (
    <>
      <table className="permission-table" aria-label={t("check.permissions")}>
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
          {permissionPolicyTable(settings, t, compact).map((row) => (
            <tr key={row.key}>
              <th scope="row">{row.label}</th>
              <td>{row.enforced}</td>
              <td>{row.reportOnly}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {hidden && <p className="muted">{hidden}</p>}
    </>
  );
}
