import type { OwnPathsState } from "../../useOwnPaths.ts";
import type { ProjectStatus } from "../../project.ts";

const longFileName = `${"staging-shop-checkout-and-account-pages-".repeat(3)}project.json`;

const ownPathKeys = [
  "error.ownPathsRead",
  "error.ownPathsSize",
  "error.ownPathsText",
  "error.ownPathsEmpty",
  "error.ownPathsCount",
  "error.ownPathsInvalid",
  "error.ownPathsLong",
  "error.ownPathsListed",
  "error.ownPathsHarmful",
  "error.ownPathsRepeated",
] as const;

/** Every state of the paths for exposed files, with the longest name and every error. */
export const ownPathsStates: [string, OwnPathsState, boolean][] = [
  ["none", { kind: "none" }, false],
  ["opening", { kind: "opening" }, false],
  [
    "a list",
    {
      kind: "loaded",
      choice: {
        fileName: longFileName.replace(".json", ".txt"),
        paths: Array.from({ length: 100 }, (_, index) => `/backup-${index}.zip`),
      },
    },
    false,
  ],
  ...ownPathKeys.map((key): [string, OwnPathsState, boolean] => [
    key,
    { kind: "error", error: { key, line: 1204, first: 17 } },
    false,
  ]),
  [
    "disabled",
    { kind: "loaded", choice: { fileName: "paths.txt", paths: ["/backup-2024.zip"] } },
    true,
  ],
];

/** Every line the form can show about project files, with the longest values. */
export const projectStatuses: [string, ProjectStatus][] = [
  ["hint", { kind: "hint" }],
  ["opening", { kind: "opening" }],
  ["saving", { kind: "saving" }],
  ["opened", { kind: "opened", fileName: "shop.json", bearer: false }],
  ["opened with token", { kind: "opened", fileName: longFileName, bearer: true }],
  ["saved", { kind: "saved", fileName: "shop.json", bearer: false }],
  ["saved with token", { kind: "saved", fileName: longFileName, bearer: true }],
  ["cancelled", { kind: "cancelled" }],
  ["wrong value", { kind: "error", error: { key: "error.projectValue", setting: "probeHttp3" } }],
  [
    "unknown long name",
    {
      kind: "error",
      error: { key: "error.projectUnknown", setting: `${"x".repeat(64)}...` },
    },
  ],
  ["syntax", { kind: "error", error: { key: "error.projectSyntax", line: 1204 } }],
  ["report instead", { kind: "error", error: { key: "error.projectIsReport" } }],
  [
    "address in the file",
    {
      kind: "error",
      error: { key: "error.bearerOneOrigin", index: 19 },
      address: { position: 20, source: "file" },
    },
  ],
  [
    "row of the form",
    {
      kind: "error",
      error: { key: "error.addressRepeated", index: 3 },
      address: { position: 5, source: "form" },
    },
  ],
  [
    "accepted warning in the file",
    {
      kind: "error",
      error: { key: "error.acceptedOverlap", accepted: 99, first: 0 },
      accepted: { position: 100, source: "file" },
    },
  ],
  [
    "accepted warning in the form",
    {
      kind: "error",
      error: { key: "error.acceptedAddress", accepted: 3 },
      accepted: { position: 4, source: "form" },
    },
  ],
  [
    "wrong last day",
    {
      kind: "error",
      error: { key: "error.projectValue", setting: "lastDay", accepted: 1 },
      accepted: { position: 2, source: "file" },
    },
  ],
];
