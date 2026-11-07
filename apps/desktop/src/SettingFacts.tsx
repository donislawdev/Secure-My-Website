export function SettingFacts({
  rows,
}: {
  rows: readonly { key: string; label: string; value: string }[];
}) {
  return (
    <dl className="setting-facts">
      {rows.map((row) => (
        <div key={row.key}>
          <dt>{row.label}</dt>
          <dd>{row.value}</dd>
        </div>
      ))}
    </dl>
  );
}
