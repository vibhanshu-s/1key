// Makes the key that signs updates, once for the whole life of 1Key:
//   node scripts/update-key.mjs <file outside this folder>
// The private half goes into that file. Never publish or commit it, and keep a
// copy on another device: without it no installed 1Key can be updated any more.
// The public half goes into internal/onekey/updatekey.go.
import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto";
const root = path.join(import.meta.dirname, ".."), go = path.join(root, "internal", "onekey", "updatekey.go");
const file = path.resolve(process.argv[2] || fail("say where to keep the key: node scripts/update-key.mjs <file>"));
function fail(m) { console.error(m); process.exit(1); }
const inside = path.relative(root, file);
if (!inside.startsWith("..") && !path.isAbsolute(inside)) fail("the key must not be inside the project's folder");
const src = fs.readFileSync(go, "utf8");
if (!src.includes('const UpdateKey = ""')) fail("there is already a key in updatekey.go. Installed 1Keys accept only that one");
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
fs.writeFileSync(file, privateKey.export({ type: "pkcs8", format: "pem" }), { flag: "wx", mode: 0o600 }); // never over an existing file
const pub = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("hex");
fs.writeFileSync(go, src.replace('const UpdateKey = ""', `const UpdateKey = "${pub}"`));
console.log(`private key: ${file}\npublic key:  ${pub} (now in internal/onekey/updatekey.go)`);
