import type { Translate } from "./i18n.ts";
import { isRecord, isSavedAddress } from "./savedValues.ts";

const resourceKinds = ["script", "style", "frame", "object", "image", "media", "form"] as const;
const codeKinds = ["script", "style"];

/** A resource of the page, its address without query string. */
export interface PageResource {
  kind: (typeof resourceKinds)[number];
  address: string;
}

/** Mirrors MAX_EXAMPLES in page/resources.rs. */
const maxExamples = 5;

/** Examples of `count` resources, so there cannot be more of them than that. */
function isExampleList(
  value: unknown,
  count: number,
  isExample: (kind: unknown, address: string) => boolean,
) {
  return (
    Array.isArray(value) &&
    value.length <= maxExamples &&
    value.length <= count &&
    value.every(
      (item: unknown) =>
        isRecord(item) && isSavedAddress(item.address) && isExample(item.kind, item.address),
    )
  );
}

/** Scripts and stylesheets. */
export const isCodeList = (value: unknown, count: number) =>
  isExampleList(value, count, (kind) => (codeKinds as unknown[]).includes(kind));

/** Resources of any kind with an http:// address. */
export const isInsecureList = (value: unknown, count: number) =>
  isExampleList(
    value,
    count,
    (kind, address) =>
      (resourceKinds as readonly unknown[]).includes(kind) && address.startsWith("http://"),
  );

export const describedResources = (list: PageResource[], t: Translate) =>
  list.map((item) => {
    const kind = t(`resource.${item.kind}`);
    return `${item.address} (${kind})`;
  });
