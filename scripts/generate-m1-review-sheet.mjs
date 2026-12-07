import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { diffOpenApiSpecs, parseUntrustedOpenApiSpec } from "../apps/worker/dist/index.js";

function loadStripeSpec(tag) {
  const filePath = path.resolve(
    process.cwd(),
    "tests",
    "fixtures",
    "stripe",
    `${tag}.openapi.spec3.json.gz`
  );
  return gunzipSync(readFileSync(filePath)).toString("utf8");
}

function escapeCell(value) {
  if (value === null || value === undefined || value === "") return "—";
  return String(value).replace(/\|/g, "\\|").replace(/\r?\n/g, " ").slice(0, 180);
}

const raw2595 = loadStripeSpec("v2595");
const raw2600 = loadStripeSpec("v2600");
const raw2603 = loadStripeSpec("v2603");

const [p2595, p2600, p2603] = await Promise.all([
  parseUntrustedOpenApiSpec(raw2595),
  parseUntrustedOpenApiSpec(raw2600),
  parseUntrustedOpenApiSpec(raw2603)
]);

const pairs = [
  { label: "v2595 -> v2600", changes: diffOpenApiSpecs(p2595.doc, p2600.doc) },
  { label: "v2600 -> v2603", changes: diffOpenApiSpecs(p2600.doc, p2603.doc) }
];

const total = pairs.reduce((sum, p) => sum + p.changes.length, 0);
const counts = { breaking: 0, deprecation: 0, additive: 0 };
for (const p of pairs) {
  for (const c of p.changes) {
    counts[c.kind] += 1;
  }
}

const lines = [
  "# M1 Human Review Sheet — Stripe Historical Spec Diff",
  "",
  "- **Vendor:** Stripe (`github.com/stripe/openapi`, `latest/openapi.spec3.json`)",
  `- **Spec Versions Diffed:** \`v2595\` (${p2595.rawVersionLabel ?? "unknown"}) → \`v2600\` (${p2600.rawVersionLabel ?? "unknown"}) → \`v2603\` (${p2603.rawVersionLabel ?? "unknown"})`,
  `- **Total Detected Changes:** ${total} (\`breaking\`: ${counts.breaking}, \`deprecation\`: ${counts.deprecation}, \`additive\`: ${counts.additive})`,
  "",
  "## Labeling Instructions (Phase 2 Human Checkpoint)",
  "",
  "Review each detected change below and replace `[ ]` in the **Human Verdict** column with one of:",
  "- `correct`",
  "- `wrong class`",
  "- `false positive`",
  "- `missed` (add missed changes in a row at the bottom)",
  "",
  "| # | Version Pair | Kind | Method | Path | Operation ID | Reason | Summary | Human Verdict |",
  "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
];

let rowNum = 0;
for (const p of pairs) {
  for (const c of p.changes) {
    rowNum += 1;
    lines.push(
      `| ${rowNum} | ${p.label} | \`${c.kind}\` | ${escapeCell(c.method)} | \`${escapeCell(c.path)}\` | ${escapeCell(c.operationId)} | \`${c.detail.reason}\` | ${escapeCell(c.detail.summary)} | [ ] |`
    );
  }
}

lines.push("");
lines.push("## Agreement Summary (Fill after labeling)");
lines.push("");
lines.push("- Total reviewed: `0 / " + total + "`");
lines.push("- `correct`: `0`");
lines.push("- `wrong class`: `0`");
lines.push("- `false positive`: `0`");
lines.push("- `missed`: `0`");
lines.push("- **Agreement %:** `TBD`");
lines.push("");

const outPath = path.resolve(process.cwd(), "docs", "m1-review-sheet.md");
writeFileSync(outPath, `${lines.join("\n")}\n`, "utf8");
console.log(
  `Generated ${outPath}: total=${total} (breaking=${counts.breaking}, deprecation=${counts.deprecation}, additive=${counts.additive})`
);

