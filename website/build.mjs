// Builds website/site/, a plain folder any static host can serve.
//   node website/build.mjs [--url https://your-domain]
// Takes the Windows program from dist/ and checks it against SHA256SUMS first.
// Publishes nothing.
import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto";
const here = import.meta.dirname, dist = path.join(here, "..", "dist"), src = path.join(here, "src"), out = path.join(here, "site");
const u = process.argv.indexOf("--url"), url = u > 0 ? new URL(process.argv[u + 1]).href.replace(/\/$/, "") : "";
const sums = fs.readFileSync(path.join(dist, "SHA256SUMS"), "utf8").trim().split("\n").map(l => l.trim().split(/\s+\*?/));
const [want, file] = sums.find(s => /windows-amd64\.exe$/.test(s[1])) ?? [];
if (!file) throw new Error("no Windows build in dist/: run scripts/build-1key-dist.sh");
const exe = fs.readFileSync(path.join(dist, file)), sha = crypto.createHash("sha256").update(exe).digest("hex");
if (sha !== want) throw new Error(file + " does not match dist/SHA256SUMS");
fs.rmSync(out, { recursive: true, force: true });
fs.cpSync(src, out, { recursive: true });
fs.mkdirSync(path.join(out, "downloads"));
fs.writeFileSync(path.join(out, "downloads", file), exe);
fs.writeFileSync(path.join(out, "downloads", "SHA256SUMS"), `${sha}  ${file}\n`);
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
const page = fs.readFileSync(path.join(src, "index.html"), "utf8").replace("{{SOCIAL}}", social).replace("{{LINKS}}", foot.length ? `<nav aria-label="Contact and source">${foot.join("")}</nav>` : "").replaceAll("{{FILE}}", file).replaceAll("{{SHA}}", sha).replaceAll("{{SIZE}}", (exe.length / 1e6).toFixed(0));
if (page.includes("{{")) throw new Error("a placeholder was left in the page");
fs.writeFileSync(path.join(out, "index.html"), page);
const newer = ["cmd", "internal"].flatMap(d => fs.readdirSync(path.join(here, "..", d), { recursive: true }).map(f => path.join(here, "..", d, f))).filter(f => f.endsWith(".go") && !f.endsWith("_test.go") || /ui[\\/]|page\.js$/.test(f)).filter(f => fs.statSync(f).mtimeMs > fs.statSync(path.join(dist, file)).mtimeMs);
console.log(`site ready: ${out}\n${file}  ${sha}`);
if (!url) console.log("NOTE: no --url given, so link previews have no picture.");
for (const k of ["contact", "github"]) if (!links[k]) console.log(`NOTE: no ${k} address in website/links.json, so the footer has no ${k} link.`);
if (newer.length) console.log(`WARNING: ${newer.length} source file(s) changed after this program was built. Rebuild with scripts/build-1key-dist.sh before you publish.`);
