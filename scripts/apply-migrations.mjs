import { readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";

const target =
  process.argv[2] ??
  process.env.SUPABASE_DB_URL ??
  process.env.TEST_DATABASE_URL ??
  process.env.SUPABASE_PROJECT_REF;

if (!target) {
  console.error("Usage: node scripts/apply-migrations.mjs <project-ref|db-url>");
  process.exit(1);
}

const migrationsDir = path.resolve(process.cwd(), "supabase", "migrations");
const files = readdirSync(migrationsDir)
  .filter((name) => /^\d{14}_.+\.sql$/.test(name))
  .sort();

function runSupabaseQuery(args) {
  const isWin = process.platform === "win32";
  const allArgs = ["supabase", "db", "query", `--remote=${target}`, ...args];
  const res = isWin
    ? spawnSync(
        [
          "npx",
          ...allArgs.map((arg) =>
            /[\s"'();&|<>]/.test(arg) ? `"${arg.replace(/"/g, '\\"')}"` : arg
          )
        ].join(" "),
        { encoding: "utf8", shell: true }
      )
    : spawnSync("npx", allArgs, { encoding: "utf8", shell: false });

  if (res.status !== 0) {
    process.stderr.write(res.stderr || res.stdout || "supabase db query failed\n");
    process.exit(res.status ?? 1);
  }
  return res.stdout;
}

const appliedRaw = runSupabaseQuery([
  "--read-only",
  "--output-format",
  "json",
  "select version from supabase_migrations.schema_migrations;"
]);

let appliedVersions = new Set();
try {
  const parsed = JSON.parse(appliedRaw);
  const rows = Array.isArray(parsed?.rows) ? parsed.rows : [];
  appliedVersions = new Set(rows.map((r) => String(r.version)));
} catch {
  // Fallback if output includes leading target banner before JSON
  const match = appliedRaw.match(/\{[\s\S]*\}/);
  if (match) {
    const parsed = JSON.parse(match[0]);
    const rows = Array.isArray(parsed?.rows) ? parsed.rows : [];
    appliedVersions = new Set(rows.map((r) => String(r.version)));
  }
}

for (const file of files) {
  const m = /^(\d{14})_(.+)\.sql$/.exec(file);
  if (!m) continue;
  const [, version, name] = m;
  if (!version || !name) continue;
  if (appliedVersions.has(version)) {
    console.log(`Skipping already applied migration: ${file}`);
    continue;
  }

  console.log(`Applying migration: ${file}`);
  const filePath = path.join("supabase", "migrations", file);
  runSupabaseQuery(["--yes", "--file", filePath]);
  runSupabaseQuery([
    "--yes",
    `insert into supabase_migrations.schema_migrations (version, name) values ('${version}', '${name.replace(/'/g, "''")}') on conflict (version) do nothing;`
  ]);
}

console.log("All Patchwire migrations are up to date.");
