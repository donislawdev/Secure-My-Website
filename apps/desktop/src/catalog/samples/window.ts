import type { SubmitEvent } from "react";
import { addressRows } from "../../addressRows.ts";
import { comparisonSides } from "../../comparisonSides.ts";
import type { AcceptedWarning } from "../../accepted.ts";
import type { ProjectStatus } from "../../project.ts";
import type { ScanProgress, ScanRun } from "../../scan.ts";
import type { AcceptedWarningsState } from "../../useAcceptedWarnings.ts";
import type { Audit, AuditRun } from "../../useAudit.ts";
import type { AuditForm } from "../../useAuditForm.ts";
import type { PageSearch } from "../../usePageSearch.ts";
import type { ProjectFile } from "../../useProjectFile.ts";

/*
 * What the hooks of the window give its views, standing still. A screen of the
 * catalogue names only what is different in it.
 */

export const noop = () => {};

/** Rows of the address form, all filled. */
export const rowsOf = (scan: ScanRun) =>
  scan.entries.map((entry, key) => ({ key, url: entry.address }));

const { filled } = addressRows();

export function formState(partial: Partial<AuditForm> = {}): AuditForm {
  const targets = partial.targets ?? [{ key: 0, url: "" }];
  return {
    targets,
    setTarget: noop,
    addTarget: noop,
    removeTarget: noop,
    pasteTargets: () => false,
    pasteTruncated: false,
    filled: filled(targets),
    loadAddresses: noop,
    replaceAddress: noop,
    revealId: 0,
    invalidPosition: null,
    markInvalid: noop,
    authentication: "none",
    changeAuthentication: noop,
    tokenInput: { current: null },
    clearToken: noop,
    takeToken: () => null,
    probeHttp3: false,
    setProbeHttp3: noop,
    preloadList: false,
    setPreloadList: noop,
    exposedFiles: false,
    setExposedFiles: noop,
    ownPaths: { state: { kind: "none" }, paths: [], open: async () => {}, clear: noop },
    loadProject: noop,
    ...partial,
  };
}

function resultState(partial: Partial<Audit["result"]> = {}): Audit["result"] {
  return {
    scan: null,
    imported: false,
    selected: 0,
    select: noop,
    id: 0,
    comparison: null,
    comparisonSides: comparisonSides(partial.imported ?? false),
    show: noop,
    compare: noop,
    closeComparison: noop,
    clear: noop,
    ...partial,
  };
}

export function auditState({
  form,
  result,
  run = { kind: "idle" },
  failure = null,
}: {
  form?: Partial<AuditForm>;
  result?: Partial<Audit["result"]>;
  run?: AuditRun;
  failure?: Audit["failure"];
} = {}): Audit {
  return {
    form: formState(form),
    result: resultState(result),
    run,
    busy: run.kind !== "idle",
    failure,
    submit: async (event: SubmitEvent) => event.preventDefault(),
    stop: noop,
    openReport: async () => {},
    openOwnPaths: async () => {},
  };
}

// The waiting screens count from here, so their clocks show minutes, not zero.
const catalogStart = performance.now();

/** A scan that started some seconds ago. */
export const scanning = (
  seconds: number,
  progress: ScanProgress | null,
  stopping = false,
): AuditRun => ({
  kind: "scanning",
  startedAt: catalogStart - seconds * 1000,
  progress,
  stopping,
});

export function acceptedState(
  list: readonly AcceptedWarning[] = [],
  invalid: number | null = null,
): AcceptedWarningsState {
  return { list: [...list], add: noop, remove: noop, load: noop, invalid, markInvalid: noop };
}

const hint: ProjectStatus = { kind: "hint" };

export function projectState(status = hint, busy = false): ProjectFile {
  return { busy, status, open: async () => {}, save: async () => {} };
}

export function pagesState(partial: Partial<PageSearch> = {}): PageSearch {
  return {
    open: false,
    revealId: 0,
    show: noop,
    close: noop,
    site: "",
    setSite: noop,
    canSearch: false,
    status: { kind: "idle" },
    busy: false,
    stopping: false,
    submitSearch: (event: SubmitEvent) => event.preventDefault(),
    openFile: noop,
    stop: noop,
    filter: "",
    setFilter: noop,
    selection: new Set(),
    toggle: noop,
    selectSuggested: noop,
    clearSelection: noop,
    use: noop,
    ...partial,
  };
}
