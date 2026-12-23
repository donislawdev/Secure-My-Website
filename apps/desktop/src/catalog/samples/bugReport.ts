import type { BugReports } from "../../bugReport.ts";

/** A bug report as the engine writes one, with a line longer than its field. */
export const sampleReport = `## Content-Security-Policy

\u25b2 **To fix**

### Where

- \`https://shop.example.test/a/very/long/path/that/does/not/fit/into/one/line/of/the/window/at/its/smallest/size\`

### What it means

The site sends no Content-Security-Policy.

### How to see it yourself

\`\`\`
curl -sSI -X GET "https://shop.example.test/"
\`\`\`
`;

export const bugReports: BugReports = { entry: 0, write: () => Promise.resolve(sampleReport) };
