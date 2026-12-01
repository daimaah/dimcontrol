// Windows-compatible port of the ux-ui-agent-skills gate wrapper
// (gate.mjs). The original guards main() with
//   import.meta.url === `file://${process.argv[1]}`
// which only holds on POSIX (absolute paths start with "/"), so on Windows it
// silently no-ops and never writes receipts. This port uses pathToFileURL for
// the self-execution check and otherwise reproduces the wrapper's behavior:
// hash targets BEFORE the run, run the gate with DS_REQUIRE_BROWSER=1, append
// one JSONL receipt (session-scoped, same fields) so downstream checkers can
// verify a live measurement.
//
// Usage:
//   node scripts/ux-gate.mjs <gate-name> [args...]
//   node scripts/ux-gate.mjs --check <file>
//
// Env:
//   CLAUDE_PLUGIN_DATA  receipts root (default: .ds-receipts in cwd)
//   CLAUDE_SESSION_ID   receipts file scope (default: local)
//   UX_GATE_PLUGIN_ROOT plugin dir whose scripts/ holds the gates

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

// Default install location of the ux-ui-agent-skills plugin, computed from the
// user's profile rather than hard-coded. Override with UX_GATE_PLUGIN_ROOT.
const DEFAULT_PLUGIN_ROOT = join(
  process.env.USERPROFILE || "",
  ".zcode",
  "cli",
  "plugins",
  "cache",
  "ux-ui-agent-skills",
  "ux-ui-agent-skills",
  "3.1.1",
);
const ROOT = process.env.UX_GATE_PLUGIN_ROOT || DEFAULT_PLUGIN_ROOT;

function receiptsDir() {
  const data = process.env.CLAUDE_PLUGIN_DATA;
  if (data) return join(data, "receipts");
  return join(process.env.CLAUDE_PROJECT_DIR || process.cwd(), ".ds-receipts");
}

function receiptsFile() {
  const id = process.env.CLAUDE_SESSION_ID || "local";
  return join(receiptsDir(), `${id.replace(/[^\w-]/g, "")}.jsonl`);
}

function hashFile(p) {
  try {
    return createHash("sha256").update(readFileSync(p)).digest("hex").slice(0, 16);
  } catch {
    return null;
  }
}

function readReceipts() {
  const file = receiptsFile();
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
}

// A receipt is live while the file still hashes exactly as measured.
function liveReceipts(file) {
  const hash = hashFile(file);
  return readReceipts().filter(
    (r) =>
      !r.skipped &&
      r.exit === 0 &&
      r.targets.some((t) => resolve(t.path) === resolve(file) && t.sha256 === hash),
  );
}

function isSelfExec() {
  try {
    return pathToFileURL(process.argv[1]).href === import.meta.url;
  } catch {
    return false;
  }
}

function main(argv) {
  if (argv[0] === "--check") {
    const file = argv[1];
    if (!file) {
      console.log("usage: node scripts/ux-gate.mjs --check <file>");
      return 2;
    }
    const live = liveReceipts(file);
    if (!live.length) {
      console.log(`UNMEASURED or EXPIRED: no live receipt for ${file}`);
      return 1;
    }
    console.log(`OK: ${live.length} live receipt(s) for ${file}`);
    for (const r of live)
      console.log(`  ${r.at}  ${r.gate}  exit ${r.exit}  ${r.values.join(", ")}`);
    return 0;
  }

  const [gate, ...rest] = argv;
  if (!gate) {
    console.log("usage: node scripts/ux-gate.mjs <gate-name> [args...]");
    return 2;
  }
  const script = join(ROOT, "scripts", gate);
  if (!existsSync(script)) {
    console.log(`ERROR: no gate named ${gate} in ${join(ROOT, "scripts")}`);
    return 2;
  }

  const started = new Date().toISOString();
  // Hash BEFORE the run: that is the state the numbers describe.
  const targets = rest
    .filter((a) => !a.startsWith("--"))
    .map((p) => ({ path: resolve(p), sha256: hashFile(p) }));

  const r = spawnSync(process.execPath, [script, ...rest], {
    cwd: process.cwd(),
    encoding: "utf8",
    env: { ...process.env, DS_REQUIRE_BROWSER: "1" },
  });

  const out = (r.stdout || "") + (r.stderr || "");
  process.stdout.write(out);

  const receipt = {
    at: started,
    gate,
    args: rest,
    exit: r.status,
    targets,
    // Shallow record of the numbers the gate printed, for later comparison.
    values: [...out.matchAll(/-?\d+(?:\.\d+)?(:\d+)?/g)].map((m) => m[0]),
    skipped: /\bSKIPPED\b/.test(out),
    browser_required: true,
  };

  try {
    mkdirSync(receiptsDir(), { recursive: true });
    appendFileSync(receiptsFile(), JSON.stringify(receipt) + "\n");
  } catch (err) {
    console.error(`\nux-gate: could not write the receipt (${err.message}). Treat this run as unrecorded.`);
  }

  if (r.status === null) {
    console.error(`\nux-gate: ${gate} did not exit normally (signal ${r.signal}).`);
    return 2;
  }
  return r.status;
}

if (isSelfExec()) {
  process.exit(main(process.argv.slice(2)));
}
