"use strict";
(function () {
  const $ = (q, el) => (el || document).querySelector(q);
  const $$ = (q, el) => Array.from((el || document).querySelectorAll(q));
  const csrf = $('meta[name="1key-csrf"]').content;

  // In 1Key's own window calls go over the private pipe between 1Key and this
  // window, not over the network. The reply function is taken once and cannot
  // be replaced.
  const pipe = window.oneKeyCall, waiting = new Map();
  let calls = 0;
  if (pipe) Object.defineProperty(window, "oneKeyReply", { value: t => {
    const { id, reply } = JSON.parse(t), done = waiting.get(id);
    waiting.delete(id);
    if (done) done(reply);
  } });
  const overPipe = (method, path, body) => new Promise((ok, bad) => {
    const id = ++calls;
    const late = setTimeout(() => { waiting.delete(id); bad(new Error("1Key did not answer. Please try again.")); }, 125000);
    waiting.set(id, r => { clearTimeout(late); ok(r); });
    pipe(JSON.stringify({ id, token: csrf, method, path, body }));
  });

  // Elsewhere, on the dashboard, every call is encrypted with this page's own key, made for this load
  // of the page. It is never sent, and loading the page again gives another. If another program takes over 1Key's
  // address while this tab is open, it can neither read nor answer.
  const sealMeta = document.querySelector('meta[name="1key-seal"]');
  const sealKey = !pipe && crypto.subtle.importKey("raw",
    Uint8Array.from(sealMeta.content.match(/../g), h => parseInt(h, 16)), "AES-GCM", false, ["encrypt", "decrypt"]);
  sealMeta.remove();
  const enc = new TextEncoder(), dec = new TextDecoder();
  // The browser's own encoder: a backup can be many megabytes.
  const toB64 = b => new Promise((ok, bad) => {
    const f = new FileReader();
    f.onload = () => ok(f.result.slice(f.result.indexOf(",") + 1));
    f.onerror = () => bad(new Error("The file could not be read."));
    f.readAsDataURL(new Blob([b]));
  });
  const fromB64 = t => Uint8Array.from(atob(t), x => x.charCodeAt(0));

  async function post(path, body) {
    const r = await fetch("api/" + path, {
      method: "POST", credentials: "same-origin", redirect: "error",
      headers: { "X-1Key-CSRF": csrf, "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    let data = null;
    try { data = await r.json(); } catch (_) { /* ignore */ }
    if (!r.ok) throw new Error((data && data.error) || ("Request failed (" + r.status + ")"));
    return data;
  }

  async function api(method, path, body) {
    const reply = await (pipe ? overPipe : overNet)(method, path, body);
    if (reply.status >= 400) throw new Error(String((reply.body && reply.body.error) || ("Request failed (" + reply.status + ")")).replace(/[.;] (Run|Use|Add|See)\b[^.;]*: 1key .*$/, ".")); // the window needs no commands
    return reply.body;
  }

  async function overNet(method, path, body) {
    const key = await sealKey;
    const { challenge } = await post("challenge", {});
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = enc.encode(JSON.stringify({ method, path, body }));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode("1key-request|" + challenge) }, key, plain));
    plain.fill(0);
    const msg = new Uint8Array(12 + ct.length);
    msg.set(iv); msg.set(ct, 12);
    const sealed = await post("sealed", { challenge, data: await toB64(msg) });
    const digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", msg)), x => x.toString(16).padStart(2, "0")).join("");
    try {
      const d = fromB64(sealed.data);
      return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: d.slice(0, 12), additionalData: enc.encode("1key-reply|" + challenge + "|" + digest) }, key, d.slice(12))));
    } catch (_) {
      throw new Error("The program answering is not your 1Key. Nothing readable was sent to it. Close this window and open 1Key again.");
    }
  }

  function el(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") e.className = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v);
    }
    e.append(...kids.filter(k => k !== null && k !== undefined));
    return e;
  }
  const show = (e, on) => e.classList.toggle("hidden", !on);
  function toast(msg, bad, more) {
    const t = $("#toast");
    t.textContent = msg;
    if (more) t.append(" ", more);
    t.className = "toast" + (bad ? " err" : "");
    clearTimeout(toast.t);
    toast.t = setTimeout(() => show(t, false), more ? 20000 : bad ? 9000 : 4500);
  }
  // Something just saved here is often still in the clipboard, where other programs can read it.
  async function saved(msg, secret) {
    toast(msg);
    if (!secret || !(await api("POST", "clipboard/holds", { text: secret }).catch(() => ({}))).holds) return;
    const b = el("button", { type: "button", id: "clip-clear" }, "Clear the clipboard");
    b.addEventListener("click", () => attempt(async () => { await api("POST", "clipboard/clear", { text: secret }); toast("The clipboard is empty."); }));
    toast(msg + " It is still in your clipboard.", false, b);
  }
  const attempt = f => f().catch(e => toast(e.message, true));
  const when = t => { const d = new Date(t), today = new Date().toDateString() === d.toDateString(); return today ? d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) : d.toLocaleString([], { dateStyle: "medium", timeStyle: "short" }); };
  const programName = p => p.split(/[\\/]/).pop().replace(/\.exe$/i, "");
  const askDlg = $("#dlg-ask"), askForm = $("#dlg-ask-form");
  const kindText = k => k === "login" ? "Website login" : "API key";
  const tile = name => el("div", { class: "tile", "aria-hidden": "true" }, name[0].toUpperCase());
  // The program's own logo in place of the letter, where the page has one.
  function branded(li, id) {
    const logo = id && $("#l-" + id);
    if (!logo) return li;
    const svg = $("#lock-btn svg").cloneNode(true);
    svg.setAttribute("viewBox", logo.getAttribute("viewBox"));
    svg.firstElementChild.setAttribute("href", "#l-" + id);
    li.firstElementChild.className = "tile software";
    li.firstElementChild.replaceChildren(svg);
    return li;
  }
  const item = (name, about, ...buttons) => el("li", { class: "item", "data-name": name }, tile(name), el("div", { class: "what" }, el("b", {}, name), el("span", {}, about)), el("div", { class: "actions" }, ...buttons.filter(Boolean)));
  const button = (text, act, cls, onclick) => el("button", { type: "button", class: cls || "", "data-action": act, onclick }, text);

  // Secrets leave the page's fields when they are saved and when a dialog
  // closes for any reason. After a failed save they stay, masked, so nothing
  // has to be pasted twice; a passphrase is always cleared.
  function clearSecrets(root) { for (const i of $$('input[type="password"]', root)) i.value = ""; }

  // One form = one action, with its own error line and no double submits.
  function onSubmit(form, act) {
    const err = $(".form-error", form), go = $('button[type="submit"]', form);
    form.addEventListener("submit", async e => {
      e.preventDefault();
      if (go.disabled) return;
      err.textContent = "";
      const v = Object.fromEntries($$("input,select", form).filter(i => i.type !== "radio" || i.checked).map(i => [i.name, i.value]));
      go.disabled = true;
      form.setAttribute("aria-busy", "true");
      try { await act(v, form); clearSecrets(form); }
      catch (x) { err.textContent = x.message; }
      finally { form.removeAttribute("aria-busy"); go.disabled = form === askForm && Date.now() < armedAt; for (const i of $$("[name=passphrase],[name=again]", form)) i.value = ""; }
    });
  }

  // ---- before the passphrase ----

  let state = null, isOpen = false, items = [], editing = null, sureAct = null, drawn = "", codes = null, clients = [];

  function gate(which) {
    isOpen = false;
    items = []; clients = []; drawn = null; projects = { projects: [], keys: [] }; drawnProjects = ""; // a closed 1Key does not keep names around
    for (const e of $$("#items, #projects, #project-keys, #project-env, #expired ul, #activity, #sent, #clients, #more-clients ul, #agents, #other-access ul, #ask-facts, #ask-reason, #ask-also, #about, #connect-code, #backup-text, #ask-title, #ask-list, #add-dest, #dlg-edit-title, #dlg-edit-text, #dlg-sure-title, #dlg-sure-text")) e.replaceChildren();
    for (const x of $$("dialog form")) x.reset();
    editing = sureAct = null;
    show($("#toast"), false);
    document.title = "1Key";
    show($("#app"), false); show($("#gate"), true); $("#gate").inert = false; show($("#gate-wait"), false);
    show($("#open-form"), which === "open"); show($("#setup-form"), which === "setup"); show($("#restore-form"), which === "restore");
    show($("#trouble-form"), which === "trouble");
    show($("#recover-form"), which === "recover"); show($("#codes-form"), which === "codes");
    if (which !== "codes") { codes = null; $("#codes").replaceChildren(); }
    const bad = state && state.damaged, over = bad || state && !state.setup;
    if (which === "trouble") {
      $("#trouble-title").textContent = bad ? "1Key can't read its data" : "Can't open 1Key?";
      $("#trouble-text").textContent = bad ? "The files on this computer are damaged or incomplete. Close 1Key and open it again first. If this stays, restore a backup or start again."
        : "Without the passphrase nobody can open what is saved here, not even us. If you have a backup and know its passphrase, restore it. Otherwise you can start again with an empty 1Key.";
      show($("#to-open"), !bad);
    }
    for (const e of $$("#gate .over")) show(e, over);
    $("#to-setup").textContent = over ? "Back" : "Start new instead";
    $("#to-restore").textContent = over ? "Back" : "I have a backup";
    for (const d of $$("dialog[open]")) d.close();
    for (const e of $$("#gate .form-error")) e.textContent = "";
    $("#" + which + "-form " + (which === "trouble" || which === "codes" ? "button" : "input")).focus();
  }
  async function enter() {
    changes++; // an answer still under way is about the time before
    isOpen = true;
    await poll();
    if (!isOpen) return; // it was locked meanwhile
    show($("#gate"), false); show($("#app"), true);
    $("#gate").inert = true; // it may still be on its way out
    go("saved", "open");
  }
  onSubmit($("#open-form"), async v => {
    try { await api("POST", "open", { passphrase: v.passphrase }); }
    catch (e) {
      state = await api("GET", "state");
      if (state.damaged) return gate("trouble");
      throw e;
    }
    await enter();
  });
  $("#to-trouble").addEventListener("click", () => gate("trouble"));
  $("#to-open").addEventListener("click", () => gate("open"));
  $("#trouble-restore").addEventListener("click", () => gate("restore"));
  $("#trouble-setup").addEventListener("click", () => gate("setup"));
  $("#to-recover").addEventListener("click", () => gate("recover"));
  $("#recover-back").addEventListener("click", () => gate("open"));
  function drawCodes(list) {
    gate("codes");
    codes = list;
    $("#codes").style.height = "";
    $("#codes").replaceChildren(...list.map(c => el("li", {}, c)));
    $("#codes-done").textContent = "Continue without saving";
  }
  // Shows a new set of backup codes, once, and goes on to the saved items.
  async function showCodes(passphrase) {
    let r;
    try { r = await api("POST", "codes", { passphrase }); }
    catch (e) { await enter(); toast("No backup codes were made: " + e.message + " You can make them in Settings.", true); return; }
    drawCodes(r.codes);
  }
  const savedCodes = () => { $("#codes-done").textContent = "Continue"; };
  $("#codes-download").addEventListener("click", () => {
    if (!codes) return;
    const text = ["1Key backup codes, made " + new Date().toLocaleString(), "", ...codes, "", "Forgot your passphrase? Open 1Key, choose \"Use a backup code\" and enter any one of these.",
      "You then choose a new passphrase, and all of these codes end.", "", "Keep this away from the computer: whoever has a code and the computer can open 1Key.", ""].join("\r\n");
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    el("a", { href: url, download: "1Key backup codes.txt" }).click();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    savedCodes();
  });
  $("#codes-copy").addEventListener("click", () => attempt(async () => { if (codes) { await api("POST", "clipboard/copy", { text: codes.join("\n") }); savedCodes(); $("#codes-copy").textContent = "Copied for a minute"; } }));
  onSubmit($("#codes-form"), async () => { const box = $("#codes"); codes = null; box.style.height = box.offsetHeight + "px"; box.replaceChildren(); $("#codes-copy").textContent = "Copy"; await enter(); });
  onSubmit($("#recover-form"), async (v, form) => {
    if (!v.code.trim()) throw new Error("Enter one of your backup codes.");
    checkNew(v.password, v.again);
    await api("POST", "recover", { code: v.code, new: v.password });
    form.reset();
    await showCodes(v.password);
  });
  // Only from the "trouble" screen may something that is there be moved.
  const replacing = () => !state.setup;
  onSubmit($("#setup-form"), async v => {
    checkNew(v.passphrase, v.again);
    await api("POST", "setup", { passphrase: v.passphrase, replace: replacing() });
    await showCodes(v.passphrase);
  });
  $("#to-restore").addEventListener("click", () => gate(replacing() ? "trouble" : "restore"));
  $("#to-setup").addEventListener("click", () => gate(replacing() ? "trouble" : "setup"));
  onSubmit($("#restore-form"), async (v, form) => {
    const file = form.elements.file.files[0];
    if (!file) throw new Error("Choose your backup file first.");
    if (file.size > 128 * 1024 * 1024) throw new Error("This is not a 1Key backup file.");
    const r = await api("POST", "restore", { data: await toB64(file), passphrase: v.passphrase, replace: replacing() });
    await enter();
    if (r.log_altered) toast("Your backup is restored, but its activity history was changed outside 1Key. Do not rely on that history.", true);
    else toast("Your backup is restored.");
  });
  function checkNew(pass, again) {
    if (score(pass) < 2) throw new Error("Please choose a longer passphrase: at least 8 characters, not just a few repeated ones.");
    if (pass !== again) throw new Error("The two passphrases are different.");
  }
  function score(p) {
    const words = new Set(p.toLowerCase().split(/[^a-z0-9]+/).filter(w => w.length > 2)).size, kinds = new Set(p).size;
    if (p.length < 8 || kinds < 6) return p.length ? 1 : 0;
    return p.length < 12 ? 2 : p.length >= 18 || words >= 3 ? 4 : 3;
  }
  $("#setup-form [name=passphrase]").addEventListener("input", e => {
    const n = score(e.target.value);
    $("#strength").value = n;
    $("#strength-text").textContent = ["Use at least 8 characters.", "Too short or too simple.", "Short. A few random words are safer.", "Good length.", "Strong."][n];
  });

  // ---- keeping up to date ----

  // Tells 1Key someone is at the window, so it does not lock meanwhile.
  let active = true;
  for (const e of ["pointerdown", "pointermove", "keydown", "wheel"]) addEventListener(e, () => { active = true; }, { capture: true, passive: true });

  // Changing the passphrase closes 1Key for a moment. An answer from that
  // moment, or from before 1Key was opened, must not send the user to the
  // passphrase screen. changes counts such moments.
  let changes = 0, changing = 0;

  async function poll() {
    // Not for ever: questions from agents must still get through.
    if (changing && Date.now() - changing < 30000) return;
    let s;
    const before = changes;
    const used = active;
    active = false;
    try { s = await api("GET", used ? "state?active=1" : "state"); }
    catch (e) { if (!state) $("#gate-wait").textContent = e.message; return; }
    if (before !== changes) return;
    const first = !state;
    state = s;
    if (first && s.open) return enter(); // the window was closed and opened again
    if (first) return gate(s.damaged ? "trouble" : s.setup ? "setup" : "open");
    if (isOpen && !s.open) return gate("open");
    if (!s.open) return;
    drawUpdate();
    const c = $("#agent-count");
    c.textContent = s.agents.length;
    show(c, s.agents.length > 0);
    drawAsk(s.asks);
    if (page === "agents") drawAgents();
    if (page === "projects") loadProjects().catch(() => {});
  }
  setInterval(() => { if (state) poll(); }, 1500);

  // ---- an agent asks ----

  let askYes = "", asking = null, askingKind = "", armedAt = 0, lastKey = 0, sending = false;
  addEventListener("keydown", () => { lastKey = Date.now(); }, true);
  // Buttons work only after the question has been on screen for a moment, so
  // a click or key meant for something else cannot answer it.
  const arm = () => {
    armedAt = Date.now() + 900;
    $("#ask-allow").disabled = $("#ask-deny").disabled = true;
    clearTimeout(arm.t);
    arm.t = setTimeout(() => { if (!sending) $("#ask-allow").disabled = $("#ask-deny").disabled = false; }, 900);
  };
  // What the passphrase will allow is always spelled out, and any change to
  // it starts the pause again.
  const askAll = $("#ask-all");
  const alsoPicked = () => askAll.checked ? $$("#ask-also input").map(i => i.value) : $("#ask-more").open ? $$("#ask-also input:checked").map(i => i.value) : [];
  function drawPicked() {
    show($("#ask-more"), !askAll.checked && $("#ask-also").children.length > 0);
    const more = alsoPicked();
    show($("#ask-list"), more.length > 0);
    $("#ask-list").textContent = more.length ? "Your passphrase will also allow: " + more.join(", ") + "." + (askAll.checked && [askingKind, ...$$("#ask-also input").map(i => i.dataset.kind)].includes("api") ? " It may also start your projects with these API keys." : "") : "";
    $("#ask-allow").textContent = more.length ? "Allow all " + (more.length + 1) : askYes;
    arm();
  }
  $("#ask-also").addEventListener("change", drawPicked);
  askAll.addEventListener("change", drawPicked);
  $("#ask-more").addEventListener("toggle", drawPicked);
  addEventListener("focus", () => { if (asking) arm(); });
  function drawAsk(asks) {
    document.title = asks.length ? "(" + asks.length + ") Permission needed - 1Key" : "1Key";
    if (asking && !asks.some(a => a.id === asking)) { asking = null; if (askDlg.open) askDlg.close(); }
    if (asking || sending || !asks.length) return;
    if (document.hidden && window.Notification && Notification.permission === "granted" && drawAsk.told !== asks[0].id) {
      drawAsk.told = asks[0].id;
      const n = new Notification("1Key needs your permission", { body: asks[0].kind === "project" ? "Start " + asks[0].item + " with " + asks[0].keys + "?" : asks[0].kind === "address" ? "Use " + asks[0].item + " at " + asks[0].to + " too?" : asks[0].agent + " wants to use " + asks[0].item, tag: "1key", icon: "icon.png" });
      n.onclick = () => { window.focus(); n.close(); };
    }
    // Wait while the user is typing, and longer if that is in another dialog.
    // Then the question goes on top of it; what was typed there stays.
    if (Date.now() - lastKey < ($("dialog[open]") ? 5000 : 1500)) return;
    const a = asks[0];
    asking = a.id; askingKind = a.kind;
    const app = a.kind === "project"; // an app of the user, not an agent
    const moved = a.kind === "address"; // the website signs in somewhere else
    $("#ask-title").textContent = app ? "Start " + a.item + " with " + a.keys + "?" : moved ? "Use " + a.item + " at " + a.to + " too?" : "Let " + a.agent + " use " + a.item + "?";
    $("#ask-text").textContent = app ? "This command, and everything it starts, can then use " + (a.keys.includes(", ") ? "these keys" : "this key") + ", but never sees the real one. Until 1Key locks, " + (a.program.startsWith("1Key, ") ? "you" : "the same program") + " can start it again without this question."
      : moved ? "To sign in, " + a.site + " sent 1Key to another address. If you know it and usually sign in there, allow it: 1Key will then type this login there from now on. If it looks strange, don't."
      : a.kind === "login" ? "1Key will sign in to the website for it. It can then read and do things there as you, but never sees your username or password."
      : "1Key will make requests with this key for it. It can do whatever the key allows, but never sees the key.";
    show($("#ask-why"), !moved && (!app || !!a.reason));
    $("#ask-facts").replaceChildren(...(app ? [["Folder", a.folder], ["Command", a.command], ["Program", a.exe]] : []).flatMap(([t, d]) => [el("dt", {}, t), el("dd", {}, d)]),
      el("dt", {}, app ? "Used at" : moved ? "Saved for" : "Website"), el("dd", {}, a.site),
      ...(moved ? [el("dt", {}, "Sign-in at"), el("dd", {}, a.to)] : []),
      ...(a.first ? [el("dt", {}, "First request"), el("dd", {}, a.first)] : []), el("dt", {}, "Started by"), el("dd", {}, a.program));
    $("#ask-reason").textContent = a.reason || "It gave no reason.";
    $("#ask-reason").classList.toggle("given", !!a.reason);
    show($("#ask-why .hint"), !!a.reason);
    const have = (state.agents.find(x => x.id === a.agent_id) || { items: {} }).items;
    const more = app || moved ? [] : items.filter(k => k.status === "active" && k.name !== a.item && !(k.name in have));
    $("#ask-also").replaceChildren(...more.map(k => el("label", {}, el("input", { type: "checkbox", value: k.name, "data-kind": k.kind }), k.name + " (" + kindText(k.kind).toLowerCase() + ")")));
    // With nothing else saved, a session still means its projects.
    $("#ask-all-name").textContent = more.length ? "Everything else saved here too" : "Starting your projects with it too";
    show($("#ask-all-row"), more.length > 0 || a.kind === "api"); show($("#ask-until"), !app && !moved);
    $("#ask-more").open = false;
    askYes = app ? "Start it" : moved ? "Use it there too" : "Allow for this session";
    askForm.reset();
    $(".form-error", askDlg).textContent = "";
    drawPicked();
    askDlg.showModal();
    $("#ask-title").focus(); // no button or field: stray keys do nothing
  }
  onSubmit(askForm, async v => {
    if (!asking || Date.now() < armedAt) throw new Error("Please check the question first, then allow it.");
    if (!v.passphrase) throw new Error("Type your passphrase to allow this.");
    sending = true;
    try { await api("POST", "asks/" + encodeURIComponent(asking) + "/allow", { passphrase: v.passphrase, also: alsoPicked(), session: askAll.checked }); }
    finally { sending = false; $("#ask-deny").disabled = Date.now() < armedAt; }
    asking = null; askDlg.close();
  });
  async function deny() {
    if (!asking || Date.now() < armedAt) return;
    try { await api("POST", "asks/" + encodeURIComponent(asking) + "/deny"); }
    catch (e) { $(".form-error", askDlg).textContent = e.message; return; }
    asking = null; askDlg.close();
  }
  $("#ask-deny").addEventListener("click", deny);
  askDlg.addEventListener("cancel", e => { e.preventDefault(); deny(); });

  // Pressing Escape twice closes a dialog whatever the page says. That is not
  // an answer: the question comes back.
  askDlg.addEventListener("close", () => { asking = null; });

  // ---- dialogs ----

  for (const d of $$("dialog.dialog")) {
    const c = $("[data-cancel]", d);
    if (c) c.addEventListener("click", () => d.close());
    d.addEventListener("close", () => { clearSecrets(d); poll(); });
  }
  const only = (root, kind) => { for (const x of $$("[data-for]", root)) show(x, x.dataset.for === kind); };

  function sure(title, text, yes, act, calm) {
    $('#dlg-sure button[type="submit"]').className = calm ? "primary" : "danger";
    const d = $("#dlg-sure");
    $("#dlg-sure-title").textContent = title; $("#dlg-sure-text").textContent = text;
    $('button[type="submit"]', d).textContent = yes; $(".form-error", d).textContent = "";
    sureAct = act;
    d.showModal();
  }
  onSubmit($("#dlg-sure-form"), async () => { await sureAct(); $("#dlg-sure").close(); });

  // ---- adding ----

  const addDlg = $("#dlg-add"), addForm = $("#dlg-add-form"), f = n => addForm.elements[n];
  let guess = null, named = false, kind = "login", step = 1;
  function openAdd() {
    addForm.reset(); guess = null; named = false;
    $(".form-error", addForm).textContent = "";
    $("details", addForm).open = false;
    step = 1;
    addDlg.showModal();
    goStep(1);
  }
  // First the website, then what to save, then that.
  function goStep(n) {
    for (const a of addDlg.getAnimations()) if (a.id === "size") a.cancel();
    const from = n === 1 && step === 1 ? 0 : addDlg.offsetHeight;
    step = n;
    for (const x of $$("[data-step]", addForm)) show(x, Number(x.dataset.step) === n);
    $("#dlg-add-title").textContent = n === 1 ? "Add a website" : n === 2 ? "What do you want to save?" : kind === "login" ? "Login details" : "API key";
    show($("#add-back"), n > 1);
    const go = $('button[type="submit"]', addForm);
    show(go, n !== 2); go.textContent = n === 1 ? "Next" : "Save";
    $(".form-error", addForm).textContent = "";
    only(addForm, kind);
    drawDest();
    (n === 1 ? f("link") : n === 2 ? $(".choice button", addForm) : f(kind === "login" ? "email" : "secret")).focus();
    grow(from, addDlg.offsetHeight);
  }
  // The window changes size smoothly between the steps.
  function grow(from, to) {
    if (!from || from === to || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    addDlg.animate([{ height: from + "px", overflow: "clip" }, { height: to + "px", overflow: "clip" }], { id: "size", duration: 240, easing: "cubic-bezier(.16, 1, .3, 1)" });
  }
  for (const b of $$(".choice button", addForm)) b.addEventListener("click", () => { kind = b.value; goStep(3); });
  $("#add-back").addEventListener("click", () => goStep(step - 1));
  // The way a key is sent, as two fields: "header:X-Token" is a header and its name.
  function setMethod(form, style) {
    const e = form.elements, i = style.indexOf(":"), kind = i < 0 ? style : style.slice(0, i);
    e.auth.value = i > 0 && kind === "authorization" ? "word" : kind;
    e.slot.value = i < 0 ? "" : style.slice(i + 1);
    drawSlot(form);
  }
  function methodOf(form) {
    const e = form.elements, m = e.auth.value;
    return m === "word" ? "authorization:" + e.slot.value.trim() : m === "header" || m === "query" ? m + ":" + e.slot.value.trim() : m;
  }
  function drawSlot(form) {
    const m = form.elements.auth.value, names = { header: ["Name of the header", "X-Api-Token"], query: ["Name in the address", "api_key"], word: ["The word", "Token"] }[m];
    show($(".slot", form), !!names);
    if (names) { $(".slot-name", form).textContent = names[0]; form.elements.slot.placeholder = names[1]; }
  }
  function drawDest() {
    $("#add-dest").textContent = f("host").value ? "This key will only ever be sent to " + f("host").value + "." + (guess && !guess.known && f("host").value === guess.api_host ? " Check that this is the API's address." : "") : "";
    drawSlot(addForm);
    const basic = f("auth").value === "basic", unknown = !!guess && !guess.known;
    show($(".userkey", addForm), basic || unknown); show($("#userkey-hint"), unknown && !basic);
    $("#userkey-name").textContent = (guess && guess.user) || (basic ? "Username that goes with the key" : "Username that goes with the key (optional)");
  }
  async function lookAt() {
    const link = f("link").value.trim();
    if (!link || (guess && guess.asked === link)) return;
    const g = await api("POST", "guess", { link });
    if (f("link").value.trim() !== link) return;
    guess = g; g.asked = link;
    f("host").value = g.api_host; setMethod(addForm, g.auth);
    f("keyuser").value = g.username;
    if (!named) f("name").value = freeName(g.name);
    drawDest();
  }
  function freeName(n) {
    const taken = new Set(items.map(i => i.name.toLowerCase()));
    if (!taken.has(n)) return n;
    for (let i = 2; ; i++) if (!taken.has(n + "-" + i)) return n + "-" + i;
  }
  let typing;
  f("link").addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => lookAt().catch(() => {}), 350); });
  // Kaggle has two kinds of keys, sent in different ways. The new ones say so.
  f("secret").addEventListener("input", () => {
    if (f("host").value.trim().toLowerCase() === "www.kaggle.com" && f("auth").value === "basic" && f("secret").value.trim().startsWith("KGAT_")) { f("auth").value = "bearer"; drawDest(); }
  });
  f("name").addEventListener("input", () => { named = f("name").value !== ""; });
  f("host").addEventListener("input", drawDest);
  f("auth").addEventListener("change", drawDest);
  // A username is only sent with "username and key": filling it in chooses that.
  f("keyuser").addEventListener("input", () => {
    if (!guess || guess.known) return;
    const has = f("keyuser").value.trim() !== "";
    if (has && f("auth").value === "bearer") { f("auth").value = "basic"; guess.byUser = true; }
    else if (!has && guess.byUser && f("auth").value === "basic") { f("auth").value = "bearer"; guess.byUser = false; }
    drawDest();
  });
  onSubmit(addForm, async v => {
    if (!v.link.trim()) throw new Error("Paste the link of the website first.");
    await lookAt();
    if (step === 1) { goStep(2); return; }
    const name = (v.name || f("name").value).trim().replace(/\s+/g, "-"); // names have no spaces
    if (kind === "login") await api("POST", "logins", { name, link: v.link, email: v.email, username: v.username, password: v.password });
    else {
      const host = f("host").value.trim().toLowerCase(), auth = methodOf(addForm);
      const builtin = guess.provider !== "custom" && host === guess.api_host && auth === guess.auth;
      await api("POST", "keys", { name, secret: v.secret, provider: builtin ? guess.provider : "custom", host: builtin ? "" : host,
        auth: builtin ? "" : auth,
        username: auth === "basic" ? f("keyuser").value.trim() : "" });
    }
    addDlg.close();
    saved(name + " is saved.", kind === "login" ? v.password : v.secret);
    await loadItems();
    const li = $$("#items .item").find(x => x.dataset.name === name);
    if (li) { li.classList.add("fresh"); li.addEventListener("animationend", () => li.classList.remove("fresh"), { once: true }); }
  });
  $("#add-btn").addEventListener("click", openAdd);
  $("#empty-add").addEventListener("click", openAdd);

  // ---- editing ----

  const editForm = $("#dlg-edit-form"), editAuth = editForm.elements.auth;
  editAuth.append(...[...f("auth").options].map(o => o.cloneNode(true)));
  const drawEdit = () => { drawSlot(editForm); show($(".userkey", editForm), editAuth.value === "basic"); editForm.elements.keyuser.placeholder = editing.auth_style === "basic" ? "Leave empty to keep it" : ""; };
  editAuth.addEventListener("change", drawEdit);
  function edit(k) {
    const d = $("#dlg-edit");
    editing = k;
    $("form", d).reset();
    $("#dlg-edit-title").textContent = "Change " + k.name;
    $("#dlg-edit-text").textContent = "It is only used at " + k.upstream_host + ". What is saved now cannot be shown, only replaced.";
    $(".form-error", d).textContent = "";
    only(d, k.kind);
    if (k.kind === "api") { setMethod(editForm, k.auth_style); show($("#edit-method"), k.provider === "custom"); $("#edit-method").open = false; drawEdit(); }
    d.showModal();
    $("[data-for=" + k.kind + "] input" + (k.kind === "api" ? "[name=secret]" : ""), d).focus();
  }
  onSubmit(editForm, async v => {
    const k = editing, at = encodeURIComponent(k.name);
    if (k.kind === "login") await api("POST", "logins/" + at + "/edit", { host: k.upstream_host, email: v.email, username: v.username, password: v.password });
    else await api("POST", "keys/" + at + "/rotate", { host: k.upstream_host, secret: v.secret, username: editAuth.value === "basic" ? v.keyuser : "", auth: k.provider === "custom" ? methodOf(editForm) : "" });
    $("#dlg-edit").close();
    saved(k.name + " is updated.", k.kind === "login" ? v.password : v.secret);
    await loadItems();
  });
  const erase = k => sure("Remove " + k.name + "?", "1Key erases it and agents can't use it any more. This can't be undone. Your account at " + k.upstream_host + " stays as it is.",
    "Remove", async () => {
      const at = "keys/" + encodeURIComponent(k.name);
      await api("POST", at + "/revoke"); // from here on it is erased, whatever happens to the entry
      try { await api("POST", at + "/remove", {}); } catch (_) { /* it stays in the list as expired */ }
      toast(k.name + " is removed."); await loadItems();
    });
  const remove = k => sure("Delete " + k.name + "?", "This removes the expired entry from the list.", "Delete",
    async () => { await api("POST", "keys/" + encodeURIComponent(k.name) + "/remove", {}); await loadItems(); });

  // ---- pages ----

  let page = "saved";
  async function loadItems() {
    const [now, set] = await Promise.all([api("GET", "keys"), api("GET", "settings")]);
    if (!isOpen) return;
    items = now;
    drawItems();
    const some = items.some(k => k.status === "active");
    show($("#no-backup"), some && !madeAt(set));
    show($("#update-ask"), some && !!madeAt(set) && set.can_update && !set.updates); // one note at a time
  }
  function drawItems() {
    const q = $("#search").value.trim().toLowerCase();
    const live = items.filter(k => k.status === "active"), old = items.filter(k => k.status !== "active");
    show($("#search"), live.length > 6);
    show($("#empty"), !live.length); show($("#add-btn"), live.length > 0);
    $("#items").replaceChildren(...live.filter(k => !q || (k.name + " " + k.upstream_host).toLowerCase().includes(q))
      .map(k => item(k.name, kindText(k.kind) + " \u00b7 " + k.upstream_host, button("Change", "edit", "quiet", () => edit(k)), button("Remove", "remove", "quiet", () => erase(k)))));
    show($("#expired"), old.length > 0);
    $("#expired ul").replaceChildren(...old.map(k => item(k.name, kindText(k.kind) + " \u00b7 " + k.upstream_host, button("Delete", "delete", "", () => remove(k)))));
  }
  $("#search").addEventListener("input", drawItems);

  function drawAgents() {
    const sig = JSON.stringify(state.agents);
    if (sig === drawn) return;
    drawn = sig;
    const list = $("#agents");
    list.replaceChildren(...state.agents.map(a => {
      const used = Object.entries(a.items).map(([n, c]) => n + (c ? " (used " + c + (c === 1 ? " time)" : " times)") : ""));
      // No logo here: the name is what the program calls itself.
      return item(a.name, (a.session ? "Allowed for this session: " + (used.join(", ") || "nothing any more") : used.length ? "Allowed: " + used.join(", ") : "Nothing allowed yet") + (a.denied.length ? " \u00b7 not allowed: " + a.denied.join(", ") : "") + " \u00b7 " + programName(a.program) + ", since " + when(a.started_at),
        a.denied.length ? button("Let it ask again", "ask-again", "", () => attempt(async () => { await api("POST", "agents/" + encodeURIComponent(a.id) + "/ask-again"); await poll(); })) : null,
        button("Disconnect", "end", "danger", () => attempt(async () => { await api("POST", "agents/" + encodeURIComponent(a.id) + "/end"); await poll(); })));
    }));
    if (!state.agents.length) list.append(el("li", { class: "item muted" }, "No agent is using 1Key."));
    drawClients();
  }
  // Which connected agent is which program; the first that fits counts.
  const known = [["claude", /claude/], ["codex", /codex/], ["cursor", /cursor/], ["opencode", /opencode/], ["gemini", /gemini/], ["windsurf", /windsurf|codeium/], ["vscode", /vscode|visual studio code/]];
  const whoIs = a => (known.find(([, re]) => re.test((a.name + " " + programName(a.program)).toLowerCase())) || [])[0];
  async function loadClients() {
    const now = await api("GET", "clients");
    if (!isOpen) return;
    clients = now; drawClients();
  }
  function drawClients() {
    const live = new Set(state.agents.map(whoIs));
    const row = c => {
      const on = live.has(c.id);
      const text = c.state === "manual" ? "1Key can't change its settings file safely" : c.state === "moved" ? "Set up for a 1Key at another place" : on ? (c.state === "on" ? "Connected now" : "Connected now, but not in its settings")
        : c.state === "on" ? "Set up. Starts with " + c.name : "Not connected";
      const act = to => sure((to === "on" ? "Connect " : "Disconnect ") + c.name + "?", (to === "on" ? "1Key adds itself to " : "1Key takes itself out of ") + c.file + ". Nothing else in that file changes." + (to === "off" && on ? " It is cut off right away." : ""),
        to === "on" ? "Connect" : "Disconnect", async () => { clients = await api("POST", "clients/" + c.id + "/" + to);
          if (to === "off") for (const a of state.agents.filter(a => whoIs(a) === c.id)) await api("POST", "agents/" + encodeURIComponent(a.id) + "/end");
          drawClients(); await poll(); toast("Done. Restart " + c.name + " so it notices."); }, to === "on");
      const li = item(c.name, text,
        c.state === "manual" ? button("Show how", "by-hand", "", () => byHand("Add this to " + c.file + ", then restart " + c.name + ".", c.paste)) : null,
        c.state === "off" || c.state === "moved" ? button(c.state === "off" ? "Connect" : "Repair", "connect", on ? "" : "primary", () => act("on")) : null,
        c.state === "on" ? button("Disconnect", "disconnect", "quiet", () => act("off")) : null);
      if (on || c.state === "on") li.classList.add(on ? "live" : "ready");
      return branded(li, c.id);
    };
    const here = clients.filter(c => c.found || c.state === "on"), rest = clients.filter(c => !here.includes(c));
    $("#clients").replaceChildren(...here.map(row));
    $("#more-clients ul").replaceChildren(...rest.map(row));
    show($("#more-clients"), rest.length > 0);
  }
  function byHand(how, code) {
    $("#connect-how").textContent = how; $("#connect-code").textContent = code;
    $("#by-hand").open = true;
    $("#by-hand").scrollIntoView();
  }
  async function loadOther() {
    const [runs, env] = [await api("GET", "runs"), (await api("GET", "placeholders")).filter(p => p.status === "active")];
    if (!isOpen) return;
    const end = (path, id) => button("End", "end-other", "danger", () => attempt(async () => { await api("POST", path + encodeURIComponent(id) + "/revoke"); await loadOther(); }));
    $("#other-access ul").replaceChildren(
      ...runs.map(r => item(r.label, r.key + " \u00b7 until " + when(r.expires_at), end("runs/", r.run_id))),
      ...env.map(p => item(p.key, p.project + " \u00b7 until " + when(p.expires_at), end("placeholders/", p.id))));
    show($("#other-access"), runs.length + env.length > 0);
  }

  // ---- projects ----

  const projectDlg = $("#dlg-project"), projectForm = $("#dlg-project-form");
  let projects = { projects: [], keys: [] }, drawnProjects = "";
  async function loadProjects(now) {
    now = now || await api("GET", "projects");
    if (!isOpen) return;
    projects = now;
    const sig = JSON.stringify(now);
    if (sig === drawnProjects) return;
    drawnProjects = sig;
    const list = now.projects, act = (p, what) => attempt(async () => loadProjects(await api("POST", "projects/" + p.id + "/" + what)));
    $("#projects").replaceChildren(...list.map(p => {
      const on = p.runs.length > 0;
      const li = item(p.name, (on ? "Running" : p.command) + " \u00b7 " + p.keys.join(", ") + " \u00b7 " + p.folder,
        on ? button("Stop access", "stop", "danger", () => act(p, "stop")) : now.can_start ? button("Start", "start", "primary", () => attempt(async () => { await loadProjects(await api("POST", "projects/" + p.id + "/start")); toast(p.allowed ? "Starting in its own window." : "Starting. 1Key will ask you in a moment."); })) : null,
        button("Remove", "remove-project", "quiet", () => sure("Remove " + p.name + "?", "It goes from this list" + (on ? ", and can't use your keys any more" : "") + ". Its files stay as they are.", "Remove", async () => loadProjects(await api("POST", "projects/" + p.id + "/remove")))));
      if (on) li.classList.add("live");
      return li;
    }));
    show($("#project-add"), list.length > 0 && now.keys.length > 0);
    show($("#no-projects"), !list.length); show($("#projects-note"), list.length > 0);
    $("#no-projects-text").textContent = now.keys.length ? "Choose its folder and the keys it may use. It gets a stand-in, never the real key." : "First save an API key under Saved.";
    show($("#project-first"), now.keys.length > 0);
  }
  const keysPicked = () => projects.keys.filter(k => $$("#project-keys input:checked").some(i => i.value === k.name));
  function drawEnv() {
    const ks = keysPicked();
    $("#project-env").textContent = ks.length ? "Your code finds the key in " + ks.map(k => k.env_key + ", and the address to use in " + k.env_base).join("; ") + "." : "";
  }
  function openProject() {
    projectForm.reset();
    $(".form-error", projectForm).textContent = "";
    $("#project-keys").replaceChildren(...projects.keys.map(k => el("label", {}, el("input", { type: "checkbox", value: k.name }), k.name)));
    if (projects.keys.length === 1) $("#project-keys input").checked = true;
    show($("#project-pick"), projects.can_pick);
    drawEnv();
    projectDlg.showModal();
  }
  $("#project-keys").addEventListener("change", drawEnv);
  $("#project-add").addEventListener("click", openProject);
  $("#project-first").addEventListener("click", openProject);
  $("#project-pick").addEventListener("click", async e => {
    e.target.disabled = true;
    try { const r = await api("POST", "projects/pick", {}); if (r.folder) projectForm.elements.folder.value = r.folder; }
    catch (x) { $(".form-error", projectForm).textContent = x.message; }
    finally { e.target.disabled = false; }
  });
  onSubmit(projectForm, async v => {
    const now = await api("POST", "projects", { folder: v.folder.trim().replace(/^"(.*)"$/, "$1"), command: v.command, keys: keysPicked().map(k => k.name) });
    projectDlg.close();
    await loadProjects(now);
  });

  $("#copy-btn").addEventListener("click", () => attempt(async () => { await navigator.clipboard.writeText($("#connect-code").textContent); toast("Copied."); }));

  const windowIs = new Set($("meta[name='1key-window']").content.split(" "));
  const aboutWindow = ["Cannot reach the internet.",
    windowIs.has("no-pictures") ? "Does not appear in screenshots or screen sharing." : "Can appear in screenshots.",
    windowIs.has("only-signed") ? "Only runs code signed by Microsoft." : "Other programs could load code into it; with Microsoft Edge installed, 1Key prevents that."].join(" ");
  const because = d => d.program + (d.reason ? " \u00b7 It said: \u201c" + d.reason + "\u201d" : "");
  const story = {
    init: d => ["1Key was set up"], key_added: d => [d.key + " was saved", d.host], key_rotated: d => [d.key + " was changed"], key_method: d => [d.key + " is now sent in another way"], key_revoked: d => [d.key + " was erased"], key_removed: d => [d.key + " was removed from the list"],
    agent_allowed: d => ["You allowed " + d.agent + " to use " + d.key + (d.session ? ", and everything it was shown, for its session" : ""), because(d)], agent_denied: d => ["You did not allow " + d.agent + " to use " + d.key, because(d)],
    project_allowed: d => ["You allowed " + d.project.split(/[\\/]/).pop() + " to start with " + d.key, d.command + " \u00b7 started by " + programName(d.program)], project_denied: d => ["You did not allow " + d.project.split(/[\\/]/).pop() + " to start with " + d.key, d.command + " \u00b7 started by " + programName(d.program)],
    project_in_session: d => [d.agent + " may start " + d.project.split(/[\\/]/).pop() + " with " + d.key, d.command + " \u00b7 you allowed it everything for its session"],
    address_allowed: d => ["You allowed " + d.key + " to be used at another address", d.to], address_denied: d => ["You did not allow " + d.key + " to be used at another address", d.to],
    signed_in: d => [d.agent + " signed in with " + d.key, d.host + (d.at ? " at " + d.at : "") + (d.result === "ok" ? "" : " \u00b7 " + d.result)], page_action: d => [d.agent + " used the " + d.key + " page", d.action],
    proxy_call: d => d.reason === "wrong_process" ? ["Another program tried to use a project's key", "Stopped: 1Key did not start it"] : [d.key + " was used by " + String(d.project || "a program").replace(/^(agent|run):/, ""), (d.outcome === "allowed" ? "Answer " + d.status : "Stopped: " + (d.reason === "upstream_unreachable" ? "the website could not be reached" : String(d.reason).replace(/_/g, " ")))],
    placeholder_issued: d => ["Access to " + d.key + " was given to a project", d.project], placeholder_revoked: d => ["A project's access was ended"], run_started: d => [d.label + " was started with " + d.keys], run_ended: d => ["Access of a started program ended", d.reason],
    codes_made: d => ["Backup codes were made"], code_used: d => ["1Key was opened with a backup code"], client_on: d => ["1Key was added to an agent's settings", d.client], client_off: d => ["1Key was taken out of an agent's settings", d.client],
    update_checked: d => ["1Key looked for a new version", d.host], update_fetched: d => ["1Key asked for the new version", d.host], update_installed: d => ["1Key " + d.version + " was installed", "before: " + d.from],
    backup_made: d => ["A backup was made", d.file], restored: d => ["1Key was restored from a backup", "made " + when(d.made)], passphrase_changed: d => ["The passphrase was changed"], tables_upgraded: d => ["What an early 1Key saved was brought up to date"], auto_locked: d => ["1Key locked itself", "not used for " + d.minutes + " minutes"],
    passphrase_failed: d => ["Wrong passphrase entered", d.failures + (d.failures === 1 ? " time" : " times")],
  };
  async function loadActivity() {
    const skip = new Set(["provider_put", "key_used"]); // steps of an entry that is shown
    const hosts = new Map((await api("GET", "keys")).map(k => [k.name, k.upstream_host]));
    const all = await api("GET", "audit?limit=300"), rows = all.map(e => ({ ...e, event: e.event.replace("onekey.", "") })).filter(e => !skip.has(e.event));
    if (!isOpen) return;
    const sent = new Map(); // website: times, last time
    for (const e of rows) {
      const d = e.details || {};
      // A request has its website from the moment something may have been sent.
      if (!["signed_in", "update_checked", "update_fetched"].includes(e.event) && !(e.event === "proxy_call" && (d.host || d.outcome === "allowed"))) continue;
      for (const to of [d.host || hosts.get(d.key) || d.key, ...(d.at ? [d.at] : [])]) {
        const was = sent.get(to);
        sent.set(to, { n: (was ? was.n : 0) + 1, at: was ? was.at : e.timestamp });
      }
    }
    $("#sent").replaceChildren(...[...sent].map(([to, s]) => el("li", {}, el("span", {}, to), el("small", {}, s.n + (s.n === 1 ? " time" : " times") + ", last " + when(s.at)))));
    if (!sent.size) $("#sent").append(el("li", {}, all.length < 300 ? "So far: nothing." : "Lately: nothing."));
    else if (all.length >= 300) $("#sent").append(el("li", {}, el("small", {}, "Counted in the latest activity only.")));
    $("#activity").replaceChildren(...rows.map(e => {
      const [what, more] = (story[e.event] || (() => [e.event.replace(/_/g, " ")]))(e.details || {});
      return el("li", {}, el("span", {}, what), el("time", {}, when(e.timestamp)), more ? el("small", {}, String(more)) : null);
    }));
  }
  // Go writes a missing date as year 1.
  const madeAt = c => c.last_backup && !c.last_backup.startsWith("0001") ? c.last_backup : "";
  for (const b of $$("[data-backup]")) b.addEventListener("click", () => { $(".form-error", $("#dlg-backup")).textContent = ""; $("#dlg-backup").showModal(); });
  onSubmit($("#dlg-backup-form"), async v => {
    const { file, log_altered } = await api("POST", "backup", { passphrase: v.passphrase });
    $("#dlg-backup").close();
    if (log_altered) toast("Backed up to " + file + ". Your saved items are fine, but the activity history was changed outside 1Key. Do not rely on it.", true);
    else toast("Backed up to " + file);
    go(page);
  });
  $("#backup-show").addEventListener("click", () => attempt(() => api("POST", "backup/show")));
  $("#lock-after").addEventListener("change", e => attempt(async () => { await api("POST", "settings", { lock_minutes: Number(e.target.value) }); toast("Saved."); }));
  $("#pass-btn").addEventListener("click", () => { $(".form-error", $("#dlg-pass")).textContent = ""; $("#dlg-pass").showModal(); });
  onSubmit($("#dlg-pass-form"), async v => {
    checkNew(v.password, v.again);
    changing = Date.now(); changes++;
    let r;
    try { r = await api("POST", "passphrase", { old: v.passphrase, new: v.password }); }
    finally { changing = 0; changes++; }
    if (r.locked) {
      gate("open");
      $("#open-form .form-error").textContent = "Your passphrase was changed. Enter the new one.";
      return;
    }
    $("#dlg-pass").close();
    await showCodes(v.password); // the old ones have ended
  });
  async function loadSettings() {
    const c = await api("GET", "settings"), s = await api("GET", "status"), made = madeAt(c);
    if (!isOpen) return;
    $("#backup-text").textContent = (made ? "Last backup: " + when(made) + ". " : "No backup yet. ") + "Backups go to " + c.backup_dir + (c.large ? ". Your activity history is getting very long: backups stop working once the file passes 128 MB. Before that, set up a new 1Key." : "");
    show($("#backup-show"), made !== "");
    const cm = c.codes_made && !c.codes_made.startsWith("0001") ? c.codes_made : "";
    $("#codes-text").textContent = cm ? "Made " + when(cm) + ". They open 1Key if you forget your passphrase." : "You have none. They open 1Key if you forget your passphrase.";
    const pick = $("#lock-after"), at = String(c.lock_minutes);
    if (![...pick.options].some(o => o.value === at)) pick.append(el("option", { value: at }, "After " + at + " minutes"));
    pick.value = at;
    $("#about").replaceChildren(...[["Version", s.version], ["Your data", s.status.data_dir], ["Protection", s.status.protection], ...(windowIs.has("own") ? [["This window", aboutWindow]] : [])].flatMap(([a, b]) => [el("dt", {}, a), el("dd", {}, b)]));
    show($("#updates"), c.can_update);
    $("#update-text").textContent = "You have 1Key " + s.version + ". " + (c.updates === "on" ? "It asks its own website for a new version once a day." : "It looks for a new version only when you press the button.") + " Nothing you saved is sent; like any website, it sees your internet address.";
    $("#update-daily").textContent = c.updates === "on" ? "Turn off" : "Check daily";
    $("#update-daily").dataset.to = c.updates === "on" ? "off" : "on";
    const n = window.Notification ? Notification.permission : "denied";
    $("#notify-btn").textContent = n === "granted" ? "On" : "Turn on";
    $("#notify-btn").disabled = n === "granted";
  }
  $("#codes-btn").addEventListener("click", () => { $(".form-error", $("#dlg-codes")).textContent = ""; $("#dlg-codes").showModal(); });
  onSubmit($("#dlg-codes-form"), async v => {
    const r = await api("POST", "codes", { passphrase: v.passphrase });
    drawCodes(r.codes);
  });
  // ---- updates ----

  function drawUpdate() {
    const u = state && state.update;
    show($("#update-ready"), !!u);
    if (!u) return;
    $("#update-ready-text").textContent = u.busy ? "Downloading 1Key " + u.version + ". Then 1Key closes and opens again." : (u.failed ? "1Key " + u.version + " was not installed: " + u.failed + "." : "1Key " + u.version + " is ready. You have " + state.version + ".");
    $("#update-btn").textContent = u.failed ? "Try again" : "Update";
    show($("#update-btn"), !u.busy);
  }
  $("#update-btn").addEventListener("click", () => {
    const u = state.update;
    if (u) sure("Update to 1Key " + u.version + "?", (u.notes || []).map(n => "\u2022 " + n).join("\n") + "\n\n1Key downloads it, closes and opens again. You then enter your passphrase. Agents and projects that are using 1Key are interrupted. What you saved stays.",
      "Update", async () => { await api("POST", "updates/install", {}); await poll(); }, true);
  });
  const updates = async (what, say) => {
    const r = await api("POST", "updates/" + what, {});
    await poll();
    if (say) toast(say(r));
    if (page === "settings") await loadSettings();
    show($("#update-ask"), false);
  };
  const newest = r => r.update ? "1Key " + r.update.version + " is ready." : "You have the newest version.";
  $("#update-yes").addEventListener("click", () => attempt(() => updates("on", () => "1Key will tell you. You can change this in Settings.")));
  $("#update-no").addEventListener("click", () => attempt(() => updates("off", () => "1Key will not look. You can check in Settings any time.")));
  $("#update-daily").addEventListener("click", e => attempt(() => updates(e.target.dataset.to)));
  $("#update-check").addEventListener("click", async e => {
    e.target.disabled = true;
    try { await updates("check", newest); } catch (x) { toast(x.message, true); } finally { e.target.disabled = false; }
  });

  $("#quit-btn").addEventListener("click", () => sure("Quit 1Key?", "Agents can't use anything until you open it and enter your passphrase again.", "Quit", async () => { await api("POST", "quit"); }));
  $("#notify-btn").addEventListener("click", () => attempt(async () => {
    if (!window.Notification || await Notification.requestPermission() !== "granted") throw new Error("Notifications are blocked for this window.");
    await loadSettings();
  }));
  $("#verify-btn").addEventListener("click", () => attempt(async () => { const r = await api("POST", "audit/verify"); toast("The log is intact: " + r.rows_verified + " entries checked."); }));

  const loaders = { saved: loadItems, projects: async () => { drawnProjects = ""; await loadProjects(); }, agents: async () => { drawn = ""; drawAgents(); if (!$("#connect-code").textContent) { $("#connect-how").textContent = "Any agent that supports local MCP servers works. Its settings need this command:"; $("#connect-code").textContent = '"' + state.exe + '" mcp'; } await loadClients(); await loadOther(); }, activity: loadActivity, settings: loadSettings };
  const order = $$("nav button").map(b => b.dataset.page);
  function go(p, way) {
    if (p !== page && !$("#toast").classList.contains("err")) show($("#toast"), false); // it was about the page before
    if (way || p !== page || !document.body.dataset.way) { // pages come in from the side their tab is on
      document.body.dataset.way = way || (order.indexOf(p) < order.indexOf(page) ? "back" : "on");
      scrollTo(0, 0);
    }
    page = p;
    for (const b of $$("nav button")) { b.classList.toggle("active", b.dataset.page === p); b.setAttribute("aria-current", b.dataset.page === p ? "page" : "false"); }
    for (const s of $$(".page")) show(s, s.id === "page-" + p);
    attempt(loaders[p]);
  }
  for (const b of $$("nav button")) b.addEventListener("click", () => go(b.dataset.page));
  $("#lock-btn").addEventListener("click", () => attempt(async () => { await api("POST", "lock"); if (isOpen) { changes++; gate("open"); } }));

  poll();
})();
