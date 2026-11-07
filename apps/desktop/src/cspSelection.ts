import contexts from "../../../resources/csp-source-contexts.json" with { type: "json" };

// Select source lists from recorded declarations. No browser permissions are inferred.
export function cspSourceNotes(directives: Record<string, string[]>, t: (key: string) => string) {
  const groups: { name: string | undefined; fallback: boolean; labels: string[] }[] = [];
  for (const context of contexts) {
    const index = context.chain.findIndex((name) => Object.hasOwn(directives, name));
    const name = context.chain[index];
    const fallback = index > 0;
    const group = groups.find((g) => g.name === name && g.fallback === fallback);
    if (group) group.labels.push(context.labelKey);
    else groups.push({ name, fallback, labels: [context.labelKey] });
  }
  const notes = new Map<string, string>();
  let absent: string | undefined;
  for (const { name, fallback, labels } of groups) {
    const names = labels.map(t).join(", ");
    if (name === undefined) absent = names;
    else
      notes.set(
        name,
        (notes.get(name) ?? "") +
          "\n" +
          t(fallback ? "csp.sourceFallback" : "csp.sourceDirect").replace("{contexts}", names),
      );
  }
  return { directives: notes, absent };
}
