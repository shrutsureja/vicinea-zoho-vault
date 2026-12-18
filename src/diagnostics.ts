import { appendFileSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

// Accept only our fixed diagnostic vocabulary. Never pass errors or API data here.
export function diagnostic(message: string): void {
  if (!/^\[zoho-vault\] (?:verification-code (?:action requested|action failed|clipboard-written)|oneauth (?:started|waiting-for-phone|approved-code-received|(?:lookup|push|poll) (?:request|http=\d{3}|protocol-status=(?:\d{3}|other) protocol-code=(?:D101|D102|other)|failed aborted=(?:true|false))))$/.test(message)) return;
  console.info(message);
  if (process.env.NODE_TEST_CONTEXT) return;
  try {
    const directory = join(homedir(), ".local", "state", "zoho-vault-personal");
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const file = join(directory, "diagnostics.log");
    try { if (statSync(file).size > 64 * 1024) writeFileSync(file, "", { mode: 0o600 }); } catch { /* first write */ }
    appendFileSync(file, `${new Date().toISOString()} ${message}\n`, { mode: 0o600 });
  } catch { /* Diagnostics must not interrupt a vault action. */ }
}
