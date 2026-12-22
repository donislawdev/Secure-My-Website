import { page } from "./accepted.ts";
import { shop, siteChoice } from "./pages.ts";
import { address, liveReport, longPath, scanOf, severalScan } from "./reports.ts";
import { auditState, pagesState, projectState, rowsOf, scanning } from "./window.ts";
import { suggestedSelection } from "../../pages.ts";
import { maxScanAddresses, type ScanProgress } from "../../scan.ts";
import type { Audit } from "../../useAudit.ts";
import type { PageSearch } from "../../usePageSearch.ts";
import type { ProjectFile } from "../../useProjectFile.ts";

/** The inspection screen in one state. What it leaves out is as when the window opens. */
export interface Screen {
  name: string;
  audit: Audit;
  project?: ProjectFile;
  pages?: PageSearch;
}

const one = rowsOf(scanOf(liveReport));
const several = rowsOf(severalScan);
const withWrongRow = [...several, { key: 9, url: "ftp://shop.example.test" }];
const oneAddress = (step: ScanProgress["step"]): ScanProgress => ({
  position: 1,
  total: 1,
  address: page,
  step,
});

/** Before a result: the empty form, each kind of wait and a scan that failed. */
export const waitingScreens: readonly Screen[] = [
  { name: "Screen: before the first inspection", audit: auditState() },
  {
    name: "Screen: looking for exposed files turned on",
    audit: auditState({
      form: { targets: one, probeHttp3: true, preloadList: true, exposedFiles: true },
    }),
  },
  {
    name: "Screen: a scan before its first answer",
    audit: auditState({ form: { targets: one }, run: scanning(0, null) }),
  },
  {
    name: "Screen: waiting for the response",
    audit: auditState({ form: { targets: one }, run: scanning(7, oneAddress({ kind: "page" })) }),
  },
  {
    name: "Screen: one address asked as other sites",
    audit: auditState({ form: { targets: one }, run: scanning(38, oneAddress({ kind: "cors" })) }),
  },
  {
    name: "Screen: the inspection failed",
    audit: auditState({
      form: { targets: one },
      failure: { key: "error.tlsUnknownIssuer", probeKey: "protocol.confirmed" },
    }),
  },
];

/** The form with several addresses, a project or found pages, and a scan of several. */
export const formScreens: readonly Screen[] = [
  {
    name: "Screen: several addresses, one with an error in the list",
    audit: auditState({
      form: { targets: withWrongRow, invalidPosition: 5 },
      failure: { key: "error.invalidUrl", probeKey: null },
    }),
  },
  {
    name: "Screen: the address limit reached by a pasted list",
    audit: auditState({
      form: {
        targets: Array.from({ length: maxScanAddresses }, (_, key) => ({
          key,
          url: address(liveReport, `/page-${key + 1}`),
        })),
        pasteTruncated: true,
      },
    }),
  },
  {
    name: "Screen: checking the third of four addresses",
    audit: auditState({
      form: { targets: several, exposedFiles: true },
      run: scanning(205, {
        position: 3,
        total: 4,
        address: address(liveReport, longPath),
        step: {
          kind: "exposedFiles",
          place: address(liveReport, "/very-long-path-segment/"),
          sent: 34,
          total: 72,
        },
      }),
    }),
  },
  {
    name: "Screen: stopping after the current address",
    audit: auditState({
      form: { targets: several, exposedFiles: true },
      run: scanning(
        3725,
        {
          position: 2,
          total: 4,
          address: address(liveReport, "/account"),
          step: { kind: "listings", sent: 2, total: 5 },
        },
        true,
      ),
    }),
  },
  {
    name: "Screen: a project with a token opened into the form",
    audit: auditState({ form: { targets: several, authentication: "bearer" } }),
    project: projectState({ kind: "opened", fileName: "shop-api.json", bearer: true }),
  },
  {
    name: "Screen: saving a project stopped at an invalid row",
    audit: auditState({ form: { targets: withWrongRow, invalidPosition: 5 } }),
    project: projectState({
      kind: "error",
      error: { key: "error.invalidUrl", index: 4 },
      address: { position: 5, source: "form" },
    }),
  },
  {
    name: "Screen: choosing a project file",
    audit: auditState({ form: { targets: several } }),
    project: projectState({ kind: "opening" }, true),
  },
  {
    name: "Screen: choosing pages found in a sitemap",
    audit: auditState({ form: { targets: [{ key: 0, url: shop }] } }),
    pages: pagesState({
      open: true,
      site: shop,
      canSearch: true,
      status: { kind: "found", choice: siteChoice },
      selection: suggestedSelection(siteChoice),
    }),
  },
];
