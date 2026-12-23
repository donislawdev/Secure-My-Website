import { factRow, listRow, type FactRow } from "./factRow.ts";
import { fill, type Translate } from "./i18n.ts";
import { isRecord } from "./savedValues.ts";

/** The certificate the site showed. */
export interface Certificate {
  issuedUtc: string;
  expiresUtc: string;
  sanNames: string[];
  issuerCommonName: string | null;
  issuerOrganization: string | null;
  /** The server did not send the certificate that signed this one. */
  chainIncomplete: boolean;
  sanCounts: { dns: number; ip: number } | null;
}

const isUtc = (value: unknown) =>
  typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value);

const isNameCount = (value: unknown) =>
  Number.isInteger(value) && (value as number) >= 0 && (value as number) <= 65536;

const isSanName = (value: unknown) =>
  typeof value === "string" && /^[a-z0-9*.:-]{1,253}$/i.test(value);

const isIssuer = (value: unknown) => typeof value === "string" && /^[ -~]{1,128}$/.test(value);

export function isCertificate(value: unknown): value is Certificate {
  if (!isRecord(value)) return false;
  const { issuedUtc, expiresUtc, sanNames, issuerCommonName, sanCounts } = value;
  const { issuerOrganization, chainIncomplete } = value;
  return (
    isUtc(issuedUtc) &&
    isUtc(expiresUtc) &&
    Array.isArray(sanNames) &&
    sanNames.length <= 32 &&
    sanNames.every(isSanName) &&
    [issuerCommonName, issuerOrganization].every((name) => name === null || isIssuer(name)) &&
    typeof chainIncomplete === "boolean" &&
    (sanCounts === null ||
      (isRecord(sanCounts) && isNameCount(sanCounts.dns) && isNameCount(sanCounts.ip)))
  );
}

export function certificateRows(certificate: Certificate, t: Translate): FactRow[] {
  const { issuedUtc, expiresUtc, sanNames, issuerCommonName, sanCounts } = certificate;
  const organization = certificate.issuerOrganization;
  return [
    factRow("cert.issued", issuedUtc, t),
    factRow("cert.expires", expiresUtc, t),
    ...listRow("cert.sanList", sanNames, t),
    factRow("cert.issuer", issuerCommonName ?? t("value.unassessed"), t),
    ...(organization === null ? [] : [factRow("cert.issuerOrganization", organization, t)]),
    factRow(
      "cert.san",
      sanCounts
        ? fill(t("cert.sanCounts"), { dns: sanCounts.dns, ip: sanCounts.ip })
        : t("value.unassessed"),
      t,
    ),
  ];
}
