import en from "../../../resources/en.json" with { type: "json" };
import { maxScanAddresses } from "./scan.ts";
import { fill, type Translate } from "./i18n.ts";

export type Authentication = "none" | "bearer";

/** A scan project as the backend read it: the settings of a scan, never a token. */
export interface ScanProject {
  schemaVersion: 1;
  addresses: string[];
  authentication: Authentication;
  probeHttp3: boolean;
}

export interface OpenedProject {
  fileName: string;
  project: ScanProject;
}

/** Why a project could not be read or saved. */
export interface ProjectError {
  key: string;
  /** The setting the error is about, as named in the file. */
  setting?: string;
  /** The zero-based position of the address the error is about. */
  index?: number;
  /** The line of a JSON syntax error. */
  line?: number;
}

/** What the line under the form says about project files. */
export type ProjectStatus =
  | { kind: "hint" }
  | { kind: "opening" }
  | { kind: "saving" }
  | { kind: "opened"; fileName: string; bearer: boolean }
  | { kind: "saved"; fileName: string; bearer: boolean }
  | { kind: "cancelled" }
  | {
      kind: "error";
      error: ProjectError;
      /** An address of the file, or a row of the form, counted from one. */
      address?: { position: number; source: "file" | "form" };
    };

const settingsWithValues = ["addresses", "authentication", "probeHttp3"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const isCount = (value: unknown) =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

export function isOpenedProject(value: unknown): value is OpenedProject {
  if (!isRecord(value) || typeof value.fileName !== "string" || !isRecord(value.project)) {
    return false;
  }
  const project = value.project;
  return (
    project.schemaVersion === 1 &&
    Array.isArray(project.addresses) &&
    project.addresses.length > 0 &&
    project.addresses.length <= maxScanAddresses &&
    project.addresses.every((address) => typeof address === "string") &&
    (project.authentication === "none" || project.authentication === "bearer") &&
    typeof project.probeHttp3 === "boolean"
  );
}

/** A known error from the backend, or the fallback when the answer is not one. */
export function projectError(value: unknown, fallback: string): ProjectError {
  const raw = isRecord(value) ? value : { key: value };
  const key =
    typeof raw.key === "string" && raw.key.startsWith("error.") && Object.hasOwn(en, raw.key)
      ? raw.key
      : fallback;
  const error: ProjectError = { key };
  if (typeof raw.setting === "string") error.setting = raw.setting;
  if (isCount(raw.index)) error.index = raw.index as number;
  if (isCount(raw.line)) error.line = raw.line as number;
  return error;
}

/** The whole message, with the setting, the expected value and the line filled in. */
export function projectErrorText(error: ProjectError, t: Translate): string {
  const values: Record<string, string | number> = {};
  if (error.line !== undefined) values.line = error.line;
  if (error.setting !== undefined) {
    values.setting = error.setting;
    if (settingsWithValues.includes(error.setting)) {
      values.expected = t(`project.expected.${error.setting}`);
    }
  }
  return fill(t(error.key), values);
}

export function projectStatusText(status: ProjectStatus, t: Translate): string {
  switch (status.kind) {
    case "hint":
      return t("project.hint");
    case "opening":
      return t("project.opening");
    case "saving":
      return t("project.saving");
    case "opened":
      return fill(t(status.bearer ? "project.openedToken" : "project.opened"), {
        name: status.fileName,
      });
    case "saved":
      return fill(t(status.bearer ? "project.savedToken" : "project.saved"), {
        name: status.fileName,
      });
    case "cancelled":
      return t("project.cancelled");
    case "error": {
      const message = projectErrorText(status.error, t);
      if (!status.address) return message;
      const template =
        status.address.source === "file" ? "project.addressError" : "scan.addressError";
      return fill(t(template), { position: status.address.position, message });
    }
  }
}
