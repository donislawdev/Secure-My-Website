import { factRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { isCount, isErrorKey, isRecord, isSavedAddress, isStatus } from "./savedValues.ts";

/** The fields of a security.txt file that were read. */
interface SecurityFile {
  bytes: number;
  contacts: string[];
  contactCount: number;
  contactsInsecure: number;
  expires: string | null;
  expiresCount: number;
  canonicalCount: number;
  canonicalMatches: boolean;
  signed: boolean;
}

/** The security.txt check of a host. */
export interface SecurityTxt {
  address: string;
  status: number | null;
  end:
    | { kind: "found"; file: SecurityFile }
    | { kind: "missing" | "notText" | "tooLarge" }
    | { kind: "otherAddress"; location: string }
    | { kind: "failed"; key: string };
}

/** Mirrors MAX_CONTACTS in security_txt.rs. */
const maxContacts = 5;

const rfc3339 = /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/;

const isContact = (value: unknown) =>
  typeof value === "string" && value.length > 0 && value.length <= 2048 && !/\p{Cc}/u.test(value);

const isContactList = (value: unknown, count: number) =>
  Array.isArray(value) &&
  value.length <= maxContacts &&
  value.length <= count &&
  value.every(isContact);

const isExpiry = (value: unknown, count: number) =>
  value === null || (typeof value === "string" && rfc3339.test(value) && count > 0);

function isSecurityFile(value: unknown): boolean {
  if (!isRecord(value)) return false;
  const { bytes, contactCount, contactsInsecure, expiresCount, canonicalCount } = value;
  return (
    isCount(bytes) &&
    bytes <= 32 * 1024 &&
    isCount(contactCount) &&
    isCount(contactsInsecure) &&
    contactsInsecure <= contactCount &&
    isContactList(value.contacts, contactCount) &&
    isCount(expiresCount) &&
    isExpiry(value.expires, expiresCount) &&
    isCount(canonicalCount) &&
    typeof value.canonicalMatches === "boolean" &&
    (!value.canonicalMatches || canonicalCount > 0) &&
    typeof value.signed === "boolean"
  );
}

function isEnd(end: unknown): boolean {
  if (!isRecord(end)) return false;
  switch (end.kind) {
    case "found":
      return isSecurityFile(end.file);
    case "missing":
    case "notText":
    case "tooLarge":
      return true;
    case "otherAddress":
      return isSavedAddress(end.location);
    case "failed":
      return isErrorKey(end.key);
    default:
      return false;
  }
}

export function isSecurityTxt(value: unknown): value is SecurityTxt {
  if (!isRecord(value)) return false;
  const { address, status, end } = value;
  return (
    isSavedAddress(address) &&
    address.startsWith("https://") &&
    (status === null || isStatus(status)) &&
    isEnd(end)
  );
}

function contactsText({ contacts, contactCount }: SecurityFile, t: Translate) {
  if (contacts.length === 0) return t("securityTxt.noContact");
  const more = contactCount - contacts.length;
  const rest = more > 0 ? ` ${fill(t("securityTxt.andMore"), { count: more })}` : "";
  return contacts.join(", ") + rest;
}

function expiresText({ expires, expiresCount }: SecurityFile, t: Translate) {
  if (expiresCount === 0) return t("securityTxt.expiresMissing");
  if (expiresCount > 1) return fill(t("securityTxt.expiresMany"), { count: expiresCount });
  return expires ?? t("securityTxt.expiresUnreadable");
}

function fileRows(file: SecurityFile, t: Translate): FactRow[] {
  const rows = [factRow("securityTxt.contacts", contactsText(file, t), t)];
  if (file.contactsInsecure > 0) {
    rows.push(factRow("securityTxt.contactsInsecure", String(file.contactsInsecure), t));
  }
  rows.push(factRow("securityTxt.expires", expiresText(file, t), t));
  if (file.canonicalCount > 0) {
    const key = file.canonicalMatches
      ? "securityTxt.canonicalMatches"
      : "securityTxt.canonicalOther";
    rows.push(factRow("securityTxt.canonical", t(key), t));
  }
  if (file.signed) rows.push(factRow("securityTxt.signed", t("securityTxt.signedValue"), t));
  return rows;
}

function endRows(end: SecurityTxt["end"], t: Translate): FactRow[] {
  switch (end.kind) {
    case "found":
      return fileRows(end.file, t);
    case "otherAddress":
      return [factRow("securityTxt.redirect", end.location, t)];
    case "failed":
      return [factRow("securityTxt.result", t(end.key), t)];
    case "missing":
    case "notText":
    case "tooLarge":
      return [factRow("securityTxt.result", t(`securityTxt.${end.kind}`), t)];
  }
}

export function securityTxtRows({ address, status, end }: SecurityTxt, t: Translate): FactRow[] {
  const asked =
    status === null ? address : fill(t("securityTxt.addressStatus"), { address, status });
  return [factRow("securityTxt.address", asked, t), ...endRows(end, t)];
}
