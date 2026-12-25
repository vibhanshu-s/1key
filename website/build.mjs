// Builds website/site/, a plain folder any static host can serve.
//   node website/build.mjs [--url https://your-domain] --key <file made by scripts/update-key.mjs>
// To try it out elsewhere: --dist <folder with programs> --out <folder to make; what is in it is deleted>
// Takes the programs from dist/ and checks them against SHA256SUMS first.
// Publishes nothing.
import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto";
const here = import.meta.dirname, given = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? path.resolve(process.argv[i + 1]) : path.join(here, ...d); };
const dist = given("--dist", ["..", "dist"]), src = path.join(here, "src"), out = given("--out", ["site"]);
const u = process.argv.indexOf("--url"), url = u > 0 ? new URL(process.argv[u + 1]).href.replace(/\/$/, "") : "";
const sums = fs.readFileSync(path.join(dist, "SHA256SUMS"), "utf8").trim().split("\n").map(l => l.trim().split(/\s+\*?/));
// Every system has a program of its own. name is what the page calls it.
const systems = [
  { name: "WIN", ends: /windows-amd64\.exe$/, update: "update-windows-amd64.json" },
  { name: "LINUX", ends: /linux-amd64$/, update: "update-linux-amd64.json" },
  { name: "ARM", ends: /linux-arm64$/, update: "update-linux-arm64.json" },
];
for (const x of systems) {
  const [want, file] = sums.find(s => x.ends.test(s[1])) ?? [];
  if (!file) throw new Error(`no ${x.name} build in dist/: run scripts/build-1key-dist.sh`);
  const program = fs.readFileSync(path.join(dist, file)), sha = crypto.createHash("sha256").update(program).digest("hex");
  if (sha !== want) throw new Error(file + " does not match dist/SHA256SUMS");
  Object.assign(x, { file, program, sha });
}
fs.rmSync(out, { recursive: true, force: true });
fs.cpSync(src, out, { recursive: true });
fs.mkdirSync(path.join(out, "downloads"));
for (const x of systems) fs.writeFileSync(path.join(out, "downloads", x.file), x.program);
fs.writeFileSync(path.join(out, "downloads", "SHA256SUMS"), systems.map(x => `${x.sha}  ${x.file}\n`).join(""));
// What installed 1Keys read to update themselves (internal/onekey/update.go).
const keyAt = process.argv.indexOf("--key"), pub = /UpdateKey = "([0-9a-f]*)"/.exec(fs.readFileSync(path.join(here, "..", "internal", "onekey", "updatekey.go"), "utf8"))[1];
if (pub) {
  if (keyAt < 0) throw new Error("--key <file> is missing: without signed updates nobody is offered this version");
  const key = crypto.createPrivateKey(fs.readFileSync(process.argv[keyAt + 1])), own = crypto.createPublicKey(key);
  if (own.export({ type: "spki", format: "der" }).subarray(-32).toString("hex") !== pub) throw new Error("this is not the key that installed 1Keys accept");
  const { version, notes, linux } = JSON.parse(fs.readFileSync(path.join(here, "update-notes.json"), "utf8"));
  if (![notes, linux ?? notes].every(n => Array.isArray(n) && n.length <= 12)) throw new Error("update-notes.json: at most 12 notes");
  const label = Buffer.from("1key-update-v1\n");
  for (const x of systems) {
    if (!x.file.startsWith(`1key-v${version}-`)) throw new Error(`update-notes.json is about ${version}, not ${x.file}`);
    const update = Buffer.from(JSON.stringify({ version, file: x.file, size: x.program.length, sha256: x.sha, notes: x.name === "WIN" ? notes : linux ?? notes }));
    fs.writeFileSync(path.join(out, "downloads", x.update), JSON.stringify({ update: update.toString("base64"), signature: crypto.sign(null, Buffer.concat([label, update]), key).toString("base64") }) + "\n");
  }
} else console.log("NOTE: there is no key for updates, so nobody's 1Key will offer this version (docs/MAINTENANCE.md).");
fs.copyFileSync(path.join(here, "..", "THIRD_PARTY_LICENSES.txt"), path.join(out, "downloads", "THIRD_PARTY_LICENSES.txt"));
// Vercel does not read _headers, so the same rules go into its own file.
const rules = fs.readFileSync(path.join(src, "_headers"), "utf8").trim().split(/\r?\n/).slice(1).map(l => l.trim()).filter(Boolean).map(l => ({ key: l.slice(0, l.indexOf(":")), value: l.slice(l.indexOf(":") + 1).trim() }));
fs.writeFileSync(path.join(out, "vercel.json"), JSON.stringify({ headers: [{ source: "/(.*)", headers: rules }] }, null, 2) + "\n");
const social = url ? `<link rel="canonical" href="${url}/">\n<meta property="og:url" content="${url}/">\n<meta property="og:image" content="${url}/img/social.jpg">\n<meta property="og:image:alt" content="1Key: your AI agent gets in, your password stays secret.">\n<meta name="twitter:card" content="summary_large_image">` : "";
// Footer links come from links.json: "github" is the project's or owner's page, "contact" is an email address or a web page. An empty one is left out.
const links = JSON.parse(fs.readFileSync(process.env.ONEKEY_LINKS || path.join(here, "links.json"), "utf8")), foot = [];
if (links.contact) {
  const mail = /^[\w.+-]+@[\w-]+(\.[\w-]+)+$/.test(links.contact);
  if (!mail && !/^https:\/\/[^\s"<>]+$/.test(links.contact)) throw new Error("links.json: contact must be an email address or start with https://");
  foot.push(`<a href="${mail ? "mailto:" : ""}${links.contact}">${mail ? "Contact: " + links.contact : "Contact"}</a>`);
}
if (links.github) {
  if (!/^https:\/\/github\.com\/[\w.-]+(\/[\w.-]+)?\/?$/.test(links.github)) throw new Error("links.json: github must look like https://github.com/name/project");
  foot.push(`<a href="${links.github}">GitHub</a>`);
}
let page = fs.readFileSync(path.join(src, "index.html"), "utf8").replace("{{SOCIAL}}", social).replace("{{LINKS}}", foot.length ? `<nav aria-label="Contact and source">${foot.join("")}</nav>` : "");
for (const x of systems) page = page.replaceAll(`{{FILE_${x.name}}}`, x.file).replaceAll(`{{SHA_${x.name}}}`, x.sha).replaceAll(`{{SIZE_${x.name}}}`, (x.program.length / 1e6).toFixed(0));
// Screens of the Linux menu: text and colours exactly as the program wrote them (website/terminal/record.mjs).
page = page.replace(/\{\{TERM:([a-z_]+)\}\}/g, (_, n) => fs.readFileSync(path.join(here, "terminal", n + ".html"), "utf8").trimEnd());
if (page.includes("{{")) throw new Error("a placeholder was left in the page");
fs.writeFileSync(path.join(out, "index.html"), page);
const newer = ["cmd", "internal"].flatMap(d => fs.readdirSync(path.join(here, "..", d), { recursive: true }).map(f => path.join(here, "..", d, f))).filter(f => f.endsWith(".go") && !f.endsWith("_test.go") || /ui[\\/]|page\.js$/.test(f)).filter(f => fs.statSync(f).mtimeMs > fs.statSync(path.join(dist, systems[0].file)).mtimeMs);
console.log(`site ready: ${out}\n` + systems.map(x => `${x.file}  ${x.sha}`).join("\n"));
if (!url) console.log("NOTE: no --url given, so link previews have no picture.");
for (const k of ["contact", "github"]) if (!links[k]) console.log(`NOTE: no ${k} address in website/links.json, so the footer has no ${k} link.`);
if (newer.length) console.log(`WARNING: ${newer.length} source file(s) changed after this program was built. Rebuild with scripts/build-1key-dist.sh before you publish.`);
