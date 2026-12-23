import { liveReport } from "./reports.ts";
import { isReport, type Finding, type Report } from "../../model.ts";
import { OTHER_SITE } from "../../corsProbe.ts";

/** Results that only a page asked over HTTPS can have. */
const results: Record<string, Pick<Finding, "status" | "detailKey" | "guidanceKey">> = {
  https: { status: "pass", detailKey: "detail.https", guidanceKey: "guidance.https" },
  hsts: { status: "pass", detailKey: "detail.hsts", guidanceKey: "guidance.hsts" },
  mixed: {
    status: "warning",
    detailKey: "detail.mixedActive",
    guidanceKey: "guidance.mixedActive",
  },
  integrity: {
    status: "review",
    detailKey: "detail.integrityMissing",
    guidanceKey: "guidance.integrityMissing",
  },
  cspload: {
    status: "warning",
    detailKey: "detail.cspLoadBlocked",
    guidanceKey: "guidance.cspLoadBlocked",
  },
  reporting: {
    status: "warning",
    detailKey: "detail.reportingUndefined",
    guidanceKey: "guidance.reportingUndefined",
  },
  redirect: {
    status: "review",
    detailKey: "detail.redirectLate",
    guidanceKey: "guidance.redirectFirst",
  },
  securitytxt: {
    status: "info",
    detailKey: "detail.securityTxtLongExpiry",
    guidanceKey: "guidance.securityTxtLongExpiry",
  },
  caa: {
    status: "warning",
    detailKey: "detail.caaUnreadable",
    guidanceKey: "guidance.caaUnreadable",
  },
  dnssec: {
    status: "warning",
    detailKey: "detail.dnssecBroken",
    guidanceKey: "guidance.dnssecBroken",
  },
  ipv6: {
    status: "review",
    detailKey: "detail.ipv6NoConnection",
    guidanceKey: "guidance.ipv6NoConnection",
  },
  spf: { status: "warning", detailKey: "detail.spfBroken", guidanceKey: "guidance.spfBroken" },
  dmarc: {
    status: "review",
    detailKey: "detail.dmarcTesting",
    guidanceKey: "guidance.dmarcTesting",
  },
  mtasts: {
    status: "warning",
    detailKey: "detail.mtaStsBlocked",
    guidanceKey: "guidance.mtaStsBlocked",
  },
  preloadlist: {
    status: "review",
    detailKey: "detail.preloadListAtRisk",
    guidanceKey: "guidance.preloadListAtRisk",
  },
};

const report: unknown = {
  ...liveReport,
  origin: "https://shop.example.test",
  httpVersion: "HTTP/2",
  http3Probe: "confirmed",
  findings: liveReport.findings.map((finding) => ({ ...finding, ...results[finding.id] })),
  settings: {
    ...liveReport.settings,
    facts: [
      ...liveReport.settings.facts,
      { labelKey: "fact.hsts.preload", valueKey: "value.flagAbsent" },
    ],
    hsts: { maxAgeSeconds: "31536000", includeSubdomains: true },
    certificate: {
      issuedUtc: "2026-10-01T00:00:00Z",
      expiresUtc: "2027-01-30T23:59:59Z",
      sanNames: ["shop.example.test", "*.shop.example.test"],
      issuerCommonName: "Example Test CA",
      issuerOrganization: "Example Trust Services",
      chainIncomplete: false,
      sanCounts: { dns: 2, ip: 0 },
    },
    oldTls: { tls11: "accepted", tls10: "refused" },
    corsProbe: {
      answers: [
        { test: "otherSite", origin: OTHER_SITE, status: 200, result: { kind: "anySite" } },
      ],
      preflight: {
        status: 204,
        result: { kind: "allowed", credentials: false, json: true, methods: ["PUT", "DELETE"] },
      },
    },
    httpEntry: {
      steps: [
        { address: "http://shop.example.test/", status: 301 },
        { address: "http://www.shop.example.test/", status: 301 },
        { address: "https://shop.example.test/", status: 200 },
      ],
      end: { kind: "page" },
    },
    page: {
      bytes: 48211,
      end: "complete",
      metaPolicies: 1,
      referrerMeta: "no-referrer",
      insecure: {
        forms: 1,
        formsOtherHost: 0,
        active: 1,
        passive: 1,
        examples: [
          { kind: "script", address: "http://cdn.example.test/analytics.js" },
          { kind: "image", address: "http://images.example.test/banner.png" },
          { kind: "form", address: "http://shop.example.test/newsletter" },
        ],
      },
      external: {
        total: 4,
        unchecked: 2,
        blocked: 0,
        uncheckedExamples: [
          { kind: "script", address: "https://cdn.example.test/analytics.js" },
          { kind: "style", address: "https://fonts.example.test/css" },
        ],
        blockedExamples: [],
      },
      cspLoad: {
        found: 7,
        blocked: 2,
        inlineBlocked: 1,
        reportOnly: 1,
        uncertain: 0,
        more: false,
        blockedExamples: [{ kind: "script", address: "https://chat.example.test/widget.js" }],
        reportOnlyExamples: [{ kind: "style", address: "https://fonts.example.test/css" }],
        scriptOrigins: ["https://cdn.example.test", "https://chat.example.test"],
        scriptOriginCount: 2,
        styleOrigins: ["https://fonts.example.test"],
        styleOriginCount: 1,
      },
    },
    reporting: {
      endpoints: ["csp-reports"],
      insecureEndpoints: [],
      endpointsUnreadable: false,
      legacyGroups: [],
      targets: [
        { source: "csp", name: "csp-reports" },
        { source: "coop", name: "isolation-reports" },
      ],
      otherTargets: 0,
      reportUri: 1,
      reportUriInsecure: 0,
      truncated: false,
    },
    integrityPolicy: {
      reportOnly: {
        destinations: ["script"],
        unreadable: false,
        blocked: 1,
        blockedExamples: [{ kind: "script", address: "https://cdn.example.test/analytics.js" }],
      },
    },
    securityTxt: {
      address: "https://shop.example.test/.well-known/security.txt",
      status: 200,
      end: {
        kind: "found",
        file: {
          bytes: 214,
          contacts: ["mailto:security@shop.example.test"],
          contactCount: 1,
          contactsInsecure: 0,
          expires: "2031-01-01T00:00:00Z",
          expiresCount: 1,
          canonicalCount: 1,
          canonicalMatches: true,
          signed: true,
        },
      },
    },
    caa: {
      host: "shop.example.test",
      end: {
        kind: "found",
        records: {
          domain: "example.test",
          issue: { names: ["ca.example.test"], count: 1, unreadable: 1, conditions: true },
          issueWildcard: { names: [], count: 0, unreadable: 0, conditions: false },
          unknownCritical: false,
        },
      },
    },
    dnssec: {
      domain: "example.test",
      end: { kind: "asked", parent: [20326], own: [2371, 34505], algorithms: [] },
    },
    ipv6: {
      host: "shop.example.test",
      end: {
        kind: "found",
        addresses: [
          "2001:db8:85a3:1111:2222:8a2e:370:7331",
          "2001:db8:85a3:1111:2222:8a2e:370:7332",
          "2001:db8:85a3:1111:2222:8a2e:370:7333",
          "2001:db8:85a3:1111:2222:8a2e:370:7334",
          "2001:db8:85a3:1111:2222:8a2e:370:7335",
        ],
        count: 8,
        connection: "failed",
      },
    },
    mail: {
      domain: "example.test",
      end: {
        kind: "asked",
        spf: {
          kind: "broken",
          problem: { kind: "term", domain: "mail.example.test", term: "ipv4:192.0.2.10" },
        },
        dmarc: {
          kind: "found",
          record: {
            domain: "example.test",
            policy: "reject",
            subdomains: "none",
            testing: true,
            reports: true,
          },
        },
      },
    },
    mtaSts: {
      domain: "example.test",
      reports: true,
      end: {
        kind: "policy",
        policy: {
          mode: "enforce",
          maxAgeSeconds: 604800,
          leftOut: ["backup-mail.example.test"],
          leftOutCount: 1,
        },
      },
    },
    preloadList: {
      host: "shop.example.test",
      end: { kind: "listed", domain: "shop.example.test", removable: true },
    },
  },
};
if (!isReport(report)) throw new Error("The https:// page of the catalogue is not a valid report");

/** A page read over HTTPS, so the checks of its HTML and of its host have something to show. */
export const securePage: Report = report;
