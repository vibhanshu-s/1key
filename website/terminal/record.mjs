// Records the screens of the Linux menu for the website, from the real program
// with example data:
//   node website/terminal/record.mjs [folder that keeps every step, for the video]
import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { execFileSync } from "node:child_process";
const here = import.meta.dirname, to = process.argv[2] ? path.resolve(process.argv[2]) : fs.mkdtempSync(path.join(os.tmpdir(), "1key-screens-"));
fs.mkdirSync(to, { recursive: true });
execFileSync("go", ["test", "-count=1", "-tags", "onekey_e2e", "./cmd/1key", "-run", "^TestRecordScreens$"], { cwd: path.join(here, "..", ".."), env: { ...process.env, ONEKEY_RECORD: to, CGO_ENABLED: "0" }, stdio: "inherit" });
// The page's rules allow no inline styles, so colours become classes.
const names = { "235,94,40": "o", "138,133,124": "q", "37,36,34": "d" };
export const clean = html => html.replace(/<b style="([^"]*)">/g, (_, s) => {
  const c = names[/color:rgb\(([\d,]+)\)/.exec(s)?.[1]] ?? "", bold = s.includes("font-weight:700");
  return `<b class="${[c, bold ? "s" : ""].filter(Boolean).join(" ") || "n"}">`;
}).replace(/<b class="n">([^<]*)<\/b>/g, "$1")
  // Which program asked depends on where the recording was made. This is where Claude Code is on Linux.
  .replace(/(Started by[^A-Z\n]*)[A-Z]:\\[\s\S]*?\.exe/g, "$1/home/you/.local/bin/claude");
for (const f of fs.readdirSync(to)) if (f.endsWith(".html")) fs.writeFileSync(path.join(to, f), clean(fs.readFileSync(path.join(to, f), "utf8")).replace(/\n+$/, "\n"));
// Nothing of the computer that recorded this may be in it.
for (const f of fs.readdirSync(to)) if (/[A-Z]:\\|AppData|\.exe/.test(fs.readFileSync(path.join(to, f), "utf8"))) throw new Error("a path of this computer is in " + f);
for (const n of ["home", "key_filled", "agents_on", "ask"]) fs.copyFileSync(path.join(to, n + ".html"), path.join(here, n + ".html"));
