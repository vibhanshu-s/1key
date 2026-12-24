(() => {
  // Runs in an isolated world: the site's own scripts cannot see or change it.
  if (globalThis.__k) return;
  const k = globalThis.__k = { els: [], filled: new WeakSet() };
  // The page with its shadow parts, and frames of the very same website.
  const roots = r => [r, ...[...r.querySelectorAll("*")].flatMap(e => e.shadowRoot ? roots(e.shadowRoot) : e.tagName === "IFRAME" ? framed(e) : [])];
  const framed = f => {
    try {
      const d = f.contentDocument, at = d && f.contentWindow.location, b = f.getBoundingClientRect();
      return d && (at.origin === location.origin || at.protocol === "about:") && shown(f) && b.width >= 100 && b.height >= 60 ? roots(d) : [];
    } catch (_) { return []; }
  };
  const all = sel => roots(document).flatMap(r => [...r.querySelectorAll(sel)]);
  const shown = e => { const s = getComputedStyle(e), b = e.getBoundingClientRect(); return s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) !== 0 && b.width > 1 && b.height > 1; };
  const clean = t => (t || "").replace(/\s+/g, " ").trim();
  const named = e => (e.getAttribute("aria-labelledby") || "").split(/\s+/).map(i => i && e.getRootNode().getElementById && e.getRootNode().getElementById(i)).map(x => x ? x.innerText : "").join(" ");
  const label = e => clean(e.getAttribute("aria-label") || clean(named(e)) || (e.labels && e.labels[0] && e.labels[0].innerText) || e.placeholder || e.innerText || e.title || e.alt || (/^(submit|button)$/.test(e.type) && e.value) || e.name);
  const set = (e, v) => {
    k.filled.add(e);
    e.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, v);
    e.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    e.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    e.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, composed: true })); // some switch their button on only then
  };
  // What a person can see and use. Many sites keep a second password box that
  // is not for people: out of the page, see-through, or hidden from readers.
  const there = e => {
    const b = e.getBoundingClientRect(), w = e.ownerDocument.defaultView;
    if (b.width <= 1 || b.height <= 1 || b.right + w.scrollX <= 0 || b.bottom + w.scrollY <= 0) return false;
    if (e.closest("[aria-hidden=true],[inert]") || !e.checkVisibility({ visibilityProperty: true })) return false;
    if (e.checkVisibility({ opacityProperty: true })) return true;
    // A see-through box counts if a click on it would reach it: its label is drawn over it.
    const hit = e.getRootNode().elementFromPoint(b.x + b.width / 2, b.y + b.height / 2);
    return !!hit && (hit === e || [...(e.labels || [])].some(l => l.contains(hit)));
  };
  const boxes = () => all("input").filter(e => shown(e) && !e.disabled && !e.readOnly);
  const fields = () => all("input").filter(e => there(e) && !e.disabled && !e.readOnly);
  const isPw = e => e.type === "password";
  const isText = e => ["text", "email", "tel", ""].includes(e.type);
  const userish = e => /user|login|email|e-mail|identifier|account|member|phone/i.test([e.name, e.id, e.autocomplete, e.placeholder, e.getAttribute("aria-label")].join(" ")) || e.type === "email";

  // Whether two hosts are one website: the same, one below the other, or
  // neighbours below a name that is not just a country ending like co.uk.
  const near = (a, b) => {
    if (a === b || a.endsWith("." + b) || b.endsWith("." + a)) return true;
    const x = a.slice(a.indexOf(".") + 1), y = b.slice(b.indexOf(".") + 1);
    return x === y && x.includes(".") && !/^[a-z]{2,3}\.[a-z]{2}$/.test(x) && !shared.test(x);
  };
  const shared = /(^|\.)(vercel\.app|netlify\.app|github\.io|gitlab\.io|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|herokuapp\.com|onrender\.com|fly\.dev|azurewebsites\.net|cloudfront\.net|amazonaws\.com|blogspot\.com|myshopify\.com|wordpress\.com)$/;
  const toSameSite = (addr, method) => {
    if (/^get$/i.test(method || "")) return false; // the login would be in the address
    if (!addr || /^javascript:/i.test(addr)) return true; // handled by the page itself
    try { const u = new URL(addr, location.href); return u.protocol === location.protocol && near(u.host, location.host); } catch (_) { return false; }
  };
  const textual = e => shown(e) && (e.tagName === "TEXTAREA" || (e.tagName === "INPUT" && (isText(e) || /^(url|search|number)$/.test(e.type))));
  // What sign-in buttons say. The second list is only that, without more words.
  const goes = "continue|next|submit|proceed|go$|enter$|weiter|fortfahren|suivant|continuer|continuar|siguiente|pr[o\u00f3]ximo|avan\u00e7ar|avanti|continua|prosegui|volgende|doorgaan|n\u00e4sta|neste|n\u00e6ste|dalej|dal\u0161\u00ed|ileri|devam|\u0434\u0430\u043b\u0435\u0435|\u043f\u0440\u043e\u0434\u043e\u043b\u0436\u0438\u0442\u044c|\u4e0b\u4e00\u6b65|\u7ee7\u7eed|\u7e7c\u7e8c|\u6b21\u3078|\u7d9a\u884c|\ub2e4\uc74c|\uacc4\uc18d|\u0906\u0917\u0947|\u0627\u0644\u062a\u0627\u0644\u064a|\u0645\u062a\u0627\u0628\u0639\u0629";
  const signs = "sign[ -]?in|log[ -]?in|log[ -]?on|sign[ -]?on|anmelden|einloggen|connexion|se connecter|s'identifier|iniciar sesi.n|iniciar|ingresar|inicia sesi.n|acceder|entrar|iniciar sess.o|accedi|entra|inloggen|aanmelden|logga in|logg inn|log ind|zaloguj( si\u0119)?|p\u0159ihl\u00e1sit( se)?|giri\u015f( yap)?|oturum a\u00e7|\u0432\u043e\u0439\u0442\u0438|\u0432\u0445\u043e\u0434|\u0443\u0432\u0456\u0439\u0442\u0438|\u767b\u5f55|\u767b\u9304|\u767b\u5165|\u30ed\u30b0\u30a4\u30f3|\u30b5\u30a4\u30f3\u30a4\u30f3|\ub85c\uadf8\uc778|\u0932\u0949\u0917 ?\u0907\u0928|\u062a\u0633\u062c\u064a\u0644 \u0627\u0644\u062f\u062e\u0648\u0644|\u0111\u0103ng nh\u1eadp|masuk";
  const word = new RegExp("^(" + signs + "|" + goes + ")(?![\\p{L}\\p{M}])", "iu");
  const exact = new RegExp("^((member|customer|user|account|secure|student|my) )?(" + signs + ")( now| here| securely)?$", "iu");
  const scopeOf = e => e.form || e.closest("section,main,dialog,div[role=dialog]") || e.ownerDocument;
  // Buttons that start another kind of sign-in, such as "Continue with Google".
  const elsewhere = /\b(google|apple|microsoft|github|gitlab|facebook|linkedin|twitter|amazon|slack|okta|sso|saml|passkey|qr|phone|face id|touch id)\b|sign ?up|register|create|forgot|reset|subscri|newsletter/i;
  // The words on a button, without arrows. "Log in or sign up" is a "Log in".
  const says = b => label(b).replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, "").replace(/^((sign|log) ?in) ?(\/|\||or|and|&) ?(sign ?up|register|join|create( an)?( account)?)$/i, "$1");
  const pressable = "button,input[type=submit],input[type=image],input[type=button],[role=button]";
  const within = r => [...new Set(roots(r).flatMap(x => [...x.querySelectorAll(pressable)]))];
  const off = b => b.disabled || b.getAttribute("aria-disabled") === "true"; // often until something is typed
  const submits = b => b.type === "submit" || b.type === "image";
  const wanted = (e, list) => {
    const bs = list.filter(b => shown(b) && !elsewhere.test(says(b)));
    const after = bs.filter(b => e.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    for (const l of [after, bs])
      for (const ok of [b => exact.test(says(b)), b => submits(b) && word.test(says(b)), b => word.test(says(b))]) {
        const b = l.find(x => ok(x) && !off(x)) || l.find(ok);
        if (b) return b;
      }
  };
  const buttonFor = e => {
    const f = e.form, own = f ? [...new Set([...within(f), ...[...f.elements].filter(x => x.matches(pressable))])] : within(scopeOf(e));
    const b = wanted(e, own);
    if (b) return b;
    const sends = f ? own.filter(b => shown(b) && submits(b) && !elsewhere.test(says(b))) : [];
    if (isPw(e) && sends.length) return sends.find(b => e.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) || sends[0];
    if (sends.length) return sends.length === 1 && (!label(sends[0]) || signing(e)) ? sends[0] : undefined; // a mere arrow, or words of its own
    // The button can be outside the form: the nearest one after the field.
    for (let n = (f || e).parentNode; n; n = n.parentNode || n.host) {
      if (n.nodeType !== 1 && n.nodeType !== 9 && n.nodeType !== 11) break;
      const near = within(n).filter(b => (!b.form || b.form === f) && e.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
      const b = wanted(e, near);
      if (b) return b;
      if (n.nodeType === 9) break;
    }
    // Some have a mere link for it, or a box that only looks like a button.
    const s = f || scopeOf(e), like = [...(s.nodeType === 9 ? e.getRootNode() : s).querySelectorAll("a,div,span,p,li,td")].filter(x => shown(x) && !x.closest("button,[role=button]")
      && (x.tagName === "A" ? (isPw(e) ? /^(?!https?:)/i : /^($|#|javascript:)/i).test(x.getAttribute("href") || "") : getComputedStyle(x).cursor === "pointer" && !x.querySelector("input,select,textarea,button,a")));
    const next = like.filter(x => e.compareDocumentPosition(x) & Node.DOCUMENT_POSITION_FOLLOWING);
    return (isPw(e) && like.find(x => x.tagName === "A" && exact.test(says(x)))) || next.find(x => exact.test(says(x)))
      || (f && next.find(x => says(x).length < 30 && word.test(says(x)) && !elsewhere.test(says(x)))) || undefined;
  };
  // The page says that it is for signing in.
  const signing = e => {
    const re = new RegExp("(^|[^\\p{L}])(" + signs + ")(?![\\p{L}\\p{M}])", "iu"), d = e.ownerDocument;
    return re.test(d.title) || [...d.querySelectorAll("h1,h2,h3,legend,[role=heading]")].some(h => shown(h) && re.test(h.innerText));
  };
  // A form is used only if it sends the login to this website, and nothing
  // else in it already has content (such as the address of another server).
  // The saved username itself, shown again on a second step, is fine.
  // So are a country code, and the search box of the page, outside the form.
  const harmless = (x, f) => /^\+\d{1,4}$/.test(x.value.trim()) || !f && (x.type === "search" || x.getAttribute("role") === "searchbox" || !!x.closest("[role=search]")
    || !!x.form && (/^(q|query|search|keywords?)$/i.test(x.name || x.id) || /search/i.test(x.form.getAttribute("action") || "")));
  const same = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();
  const usable = (e, u) => {
    const f = e.form, b = buttonFor(e);
    if (f && !toSameSite(f.getAttribute("action"), f.getAttribute("method"))) return false;
    if (b && (b.hasAttribute("formaction") || b.hasAttribute("formmethod")) && !toSameSite(b.getAttribute("formaction"), b.getAttribute("formmethod"))) return false;
    const others = (f ? [...f.elements] : boxes()).filter(x => textual(x) && x !== u && x !== e && x.value && !harmless(x, f) && !k.filled.has(x) && !(k.who || []).some(w => same(x.value, w)));
    return !others.length;
  };

  // A form that is about a newsletter and nowhere about signing in.
  const newsletter = e => {
    let s = scopeOf(e);
    if (s.nodeType === 9) for (s = e.parentElement; s && !within(s).length; s = s.parentElement); // no form: up to the first button
    const t = s && s.tagName !== "BODY" ? s.innerText || "" : "";
    return /subscribe to|subscribe$|newsletter|mailing list|updates by|stay in the loop|get updates/i.test(t.trim()) && !/sign ?in|log ?in|password/i.test(t);
  };

  // What a field takes, by what people read there: "email", "username" and
  // "phone", the best first; none if it does not say.
  const wants = e => {
    if (e.type === "email") return ["email"];
    const t = clean([e.getAttribute("aria-label"), named(e), ...[...(e.labels || [])].map(l => l.innerText), e.placeholder].join(" "));
    if (isOtp(e) || /\bcode\b/i.test(t)) return []; // "the code we sent to your email"
    const w = [];
    if (/e-?mail|correo|courriel|@/i.test(t)) w.push("email");
    if (/user ?-?(name|id)|benutzer|usuario|utilisateur|nome utente|screen name|\bhandle\b|\b(customer|client|member|membership|login|net ?banking|employee|student|staff|roll|registration|enrol?lment|account|access|card|user) ?-?(id|no|number|name)\b/i.test(t)) w.push("username");
    if (/\b(phone|mobile|cell|telephone|telefon\w*|t\u00e9l\u00e9phone|tel\u00e9fono|celular|handynummer|whatsapp)\b/i.test(t)) w.push("phone");
    if (!w.length && !t) return e.type === "tel" || /\btel\b/.test(e.autocomplete) ? ["phone"] : /\bemail\b/.test(e.autocomplete) ? ["email"] : [];
    return w;
  };
  const choose = (e, who) => {
    const w = wants(e), got = w.find(x => who[x]);
    if (got) return { gave: got, lacks: "" };
    const hint = [e.name, e.id].join(" ");
    const first = w[0] || (/mail/i.test(hint) || !/user|cust|member|client/i.test(hint) ? "email" : "username");
    return { gave: [first, "email", "username"].find(x => who[x]), lacks: w[0] || "" };
  };
  // Other boxes of the form that the website insists on. The ones for the
  // email address, username or phone number are filled in as well.
  const besides = (e, u, c, who) => {
    const out = { fill: [], ask: "" };
    for (const x of (e.form ? [...e.form.elements] : fields().filter(x => scopeOf(x) === scopeOf(e)))) {
      if (x === e || x === u || !textual(x) || !there(x) || x.disabled || x.readOnly || x.value || !(x.required || x.getAttribute("aria-required") === "true") || isOtp(x)) continue;
      const w = wants(x).find(w => who[w] && w !== c.gave);
      if (w) out.fill.push([x, who[w]]); else out.ask = out.ask || label(x).slice(0, 60) || "something else";
    }
    return out;
  };
  // Of several password boxes, the one in the form that signs in: some pages
  // have a form for new accounts next to it.
  const passwordBox = pws => {
    if (pws.length < 2) return pws[0];
    const ok = pws.filter(p => p.form && pws.filter(q => q.form === p.form).length === 1 && word.test(says(buttonFor(p) || p)));
    return ok.length === 1 ? ok[0] : null;
  };
  const joins = e => !buttonFor(e) && within(scopeOf(e)).some(b => shown(b) && /sign ?up|register|create|join/i.test(says(b)));

  // One uninterrupted step: check the site, find the fields, fill them. who
  // has the email address, username and phone number, given says which the site
  // has got. Until ready, nothing is filled in; "seen" says that a form is there.
  k.fill = (origins, who, pass, given, ready) => {
    if (!origins.includes(location.origin)) return { state: "elsewhere", at: location.origin };
    k.who = [who.email, who.username].filter(Boolean);
    const user = k.who.length > 0;
    const fs = fields(), pws = fs.filter(isPw);
    const pw = passwordBox(pws);
    if (pw === null) return { state: "not-sign-in" };
    const send = e => { const f = e.form; if (f && !f.hasAttribute("method")) f.setAttribute("method", "post"); k.last = e; };
    if (pw) {
      const scope = fs.filter(e => isText(e) && (!pw.form || e.form === pw.form) && (pw.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_PRECEDING || e.getRootNode() !== pw.getRootNode()));
      const u = scope.filter(userish).pop() || scope.pop();
      if (!usable(pw, u) || joins(pw)) return { state: "not-sign-in" };
      const c = u && user && (!given.length || !u.value && wants(u).length) && choose(u, who);
      if (c && refuses(u, c)) return { state: "needs", lacks: c.lacks };
      const more = c ? besides(pw, u, c, who) : { fill: [], ask: "" };
      if (more.ask) return { state: "more", ask: more.ask };
      if (!ready) return { state: "seen" };
      if (c) set(u, who[c.gave]);
      for (const [x, v] of more.fill) set(x, v);
      set(pw, pass);
      send(pw);
      return { state: "password", at: location.origin, lacks: c ? c.lacks : "" };
    }
    if (!user) return { state: "no-form" };
    // Some sites want the other one as well before the password. Only a field
    // that says so gets it; the first one may still be showing.
    const more = e => !given.length || (!k.filled.has(e) && !e.value && wants(e).some(x => who[x]) && !wants(e).some(x => given.includes(x)));
    const can = e => buttonFor(e) || /\busername\b/.test(e.autocomplete); // that one is only on sign-ins
    const u = fs.find(e => more(e) && isText(e) && (userish(e) || wants(e).length) && can(e) && usable(e, e) && !/subscri|newsletter|updates by|mailing/i.test(label(e)) && !newsletter(e));
    if (!u) return { state: given.length ? "waiting" : "no-form" };
    const c = choose(u, who);
    if (refuses(u, c)) return { state: "needs", lacks: c.lacks };
    if (!ready) return { state: "seen" };
    set(u, who[c.gave]);
    send(u);
    return { state: "user", gave: c.gave, lacks: c.lacks };
  };
  // The browser itself would not send such a form without an email address,
  // and a phone number cannot be replaced by anything.
  const refuses = (e, c) => c.lacks === "phone" || c.lacks === "email" && e.type === "email" && !!e.form && !e.form.noValidate;
  // Presses the page's own way to the form: "Sign in", "Continue with email",
  // or "Use your password" where a code was offered. Each only once, never one
  // that sends what is in a form, and never a link to another website.
  const byMail = /\b((sign|log)[ -]?in|continue) (with|via|using|by) (your |an )?(e-?mail|user ?name|password)\b|^(use|with|via) (your |an )?(e-?mail|user ?name)\b/i;
  const byPassword = /\b(with|use|using|enter|via|by) (my |your |a |the )?(account )?password\b/i;
  const already = /\balready (have an|registered|an? (member|user|customer))/i;
  const onlyPassword = /^(use |enter )?(my |your |a )?(password|passwort|kennwort|mot de passe|contrase\u00f1a|senha|wachtwoord|\u5bc6\u7801|\u5bc6\u78bc|\u30d1\u30b9\u30ef\u30fc\u30c9)$/i;
  const other = /\b(an?other|other|different|more|alternative) ((sign|log)[- ]?in )?(way|method)s?\b|\b(more|other) (sign|log)[- ]?in options\b/i;
  const mine = /^((my|your) (account|profile)|account)$/i;
  const has = re => e => re.test(says(e)) && !(re !== exact && /\b(link|code|otp|sms|forgot|reset|without|show|new|up|don.t)\b/i.test(says(e)));
  const mailTab = e => e.getAttribute("role") === "tab" && /^(e-?mail( address)?|user ?name)$/i.test(says(e));
  const menu = e => e.getAttribute("aria-expanded") === "false" && /\b(menu|navigation)\b/i.test(says(e)) && says(e).length < 30;
  // "last" is tried when nothing else was found for a while.
  const ways = { start: [has(byMail), has(exact), has(already), mailTab], email: [has(byMail), mailTab], password: [has(byPassword), has(onlyPassword)], more: [has(other)], last: [has(other), has(mine), menu] };
  k.press = (origins, way) => {
    if (!origins.includes(location.origin)) return false;
    k.pressed = k.pressed || new WeakSet();
    const free = e => {
      const f = e.form || e.closest("form"), a = e.closest("a[href]");
      if (f && !toSameSite(f.getAttribute("action"), f.getAttribute("method"))) return false;
      if (f && (submits(e) && e.hasAttribute("formaction") || submits(e) && fields().some(x => x.form === f))) return false;
      return !a || (/^https?:$/.test(a.protocol) && toSameSite(a.href, "post"));
    };
    const es = all("button,a[href],[role=button],[role=link],[role=tab],input[type=button],input[type=submit]").filter(e => shown(e) && !off(e) && !k.pressed.has(e) && e.getAttribute("aria-selected") !== "true");
    for (const fits of ways[way]) {
      const e = es.find(e => fits(e) && free(e));
      if (!e) continue;
      k.pressed.add(e);
      const a = e.closest("a[href]");
      if (a) a.removeAttribute("target");
      e.click();
      return true;
    }
    return false;
  };
  const text = n => (document.body ? document.body.innerText : "").slice(0, n);
  const frames = () => [...document.querySelectorAll("iframe[src]")].filter(shown).map(f => [f.src, f.getBoundingClientRect()]);
  // The website wants to see a person first. That is left to the user.
  k.human = () => /just a moment|attention required|human verification|security check|are you (a )?(human|robot)/i.test(document.title)
    || /\byou('re| are) (a )?(human|person|not a (ro)?bot)\b|(performing|complete) (a |the )?security (check|verification)|unusual traffic|complete the captcha/i.test(text(1500))
    || frames().some(([src, b]) => b.width > 200 && b.height > 100 && /captcha|challenges?\b|turnstile/i.test(src));
  // It sent a code or a link instead of asking for the password.
  k.codeSent = () => all("input").some(isOtp) || /check your (e-?mail|inbox|phone|messages)|\b(sent|emailed|texted) (you )?((an?|the|your) )?([\w-]+ ){0,3}(code|link|otp|e-?mail)\b|enter (the |your )?([\w-]+ ){0,2}(code|otp)\b/i.test(text(3000));
  // The form is in a frame of another address, where 1Key does not type.
  k.framed = () => (frames().map(([src, b]) => [new URL(src, location.href), b]).find(([u, b]) => b.width >= 200 && b.height >= 150 && u.origin !== location.origin && /sign-?in|log-?in|auth|sso|idp/i.test(u.host + u.pathname)) || [{ origin: "" }])[0].origin;
  // "wait": the button is still switched off. "enter": there is none.
  k.submit = origins => {
    let e = k.last;
    if (!origins.includes(location.origin) || !e) return "no";
    if (!e.isConnected) { // the page drew the form anew, with what was typed
      e = fields().find(x => isPw(x) === isPw(k.last) && x.value);
      if (!e) return "no";
      k.last = e; k.filled.add(e);
    }
    if (!usable(e, null)) return "no";
    const b = buttonFor(e);
    if (b && off(b)) { e.blur(); return "wait"; }
    if (b) b.click(); else if (e.form) e.form.requestSubmit(); else { e.focus(); return "enter"; }
    return "ok";
  };
  // A one-time-code field: the box a site shows for a 2FA / authenticator
  // code. Explicit autocomplete and strong OTP labels win; obvious non-auth
  // codes (coupon, promo, referral, zip, CVV) are ignored; a bare "Code" field
  // without a password box alongside it is treated as 2FA so the safe hand-off
  // wins when in doubt.
  const otpWords = /one.?time|\botp\b|2fa|two.?factor|\bmfa\b|totp|authenticat|verif|security code|pass ?code/i;
  const notOtp = /coupon|promo|discount|referral|voucher|gift|invite|zip|postal|country|area|currency|cvv|cvc|routing|swift|iban/i;
  const otpMeta = e => [e.name, e.id, e.autocomplete, e.placeholder, e.getAttribute("aria-label"), label(e)].join(" ");
  const codey = e => /\b(code|otp|token|pin)\b/i.test(otpMeta(e));
  const bareCode = e => /^\s*(enter |your |the )?(6[- ]digit |login |sign[- ]in )?code\s*$/i.test(label(e)) || /^(code|otp|token|pin|mfa|totp)$/i.test(e.name || "");
  const otpContext = e => {
    const s = scopeOf(e);
    const t = s && s !== document ? (s.innerText || "") : (document.body ? document.body.innerText.slice(0, 1200) : "");
    return otpWords.test(t) || /enter (the |your )?(\d+[- ]digit )?code|check your (email|phone|app|messages)|sent (you )?a code/i.test(t);
  };
  const isOtp = e => {
    if (!shown(e) || e.disabled || e.readOnly || isPw(e) || userish(e)) return false;
    if (!(isText(e) || e.type === "number" || e.type === "tel")) return false;
    if (e.autocomplete === "one-time-code") return true;
    const meta = otpMeta(e);
    if (notOtp.test(meta)) return false;
    if (otpWords.test(meta)) return true;
    if (e.maxLength >= 4 && e.maxLength <= 8 && (e.inputMode === "numeric" || codey(e))) return true;
    if (codey(e) && otpContext(e)) return true;
    if (bareCode(e) && !(e.form && e.form.querySelector("input[type=password]"))) return true;
    return false;
  };
  // Hide in-progress one-time codes and short numeric codes from read(), so a
  // code typed in the private window is not echoed back to the agent.
  const sensitiveValue = (e, v) => e.tagName === "INPUT" && (isOtp(e) || (e.maxLength >= 4 && e.maxLength <= 8 && (e.inputMode === "numeric" || e.type === "tel" || e.type === "number") && /^\d+$/.test(v)));
  k.otpField = () => all("input").some(isOtp);
  k.hasPassword = () => fields().some(isPw);
  k.wipe = () => { k.who = []; for (const e of all("input")) if (k.filled.has(e) && e.value) set(e, ""); };

  k.touch = () => { k.touched = true; };
  k.status = () => ({ touched: !!k.touched, ready: document.readyState, size: document.body ? document.body.innerText.length : 0, url: location.href });
  k.read = () => {
    k.els = [];
    const out = []; let line = "";
    const flush = p => { const t = clean(line); if (t) out.push((p || "") + t); line = ""; };
    const block = /^(P|DIV|SECTION|ARTICLE|MAIN|HEADER|FOOTER|NAV|ASIDE|UL|OL|LI|TABLE|TR|FORM|FIELDSET|H[1-6]|PRE|BLOCKQUOTE|DL|DT|DD|BR|HR)$/;
    const walk = n => {
      if (n.nodeType === 3) { line += n.nodeValue; return; }
      if (n.nodeType !== 1 && n.nodeType !== 11) return;
      if (n.nodeType === 1) {
        const tag = n.tagName;
        if (/^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|SVG|HEAD|IFRAME)$/i.test(tag)) return;
        const st = getComputedStyle(n);
        if (st.display === "none" || st.visibility === "hidden") return;
        const role = n.getAttribute("role") || "";
        const act = tag === "A" && n.href ? "link" : tag === "BUTTON" || role === "button" || (tag === "INPUT" && /^(submit|button|reset|image)$/.test(n.type)) ? "button"
          : tag === "SELECT" ? "choice" : tag === "TEXTAREA" || n.isContentEditable && !(n.parentElement && n.parentElement.isContentEditable) ? "text box"
          : tag === "INPUT" && n.type !== "hidden" ? (/^(checkbox|radio)$/.test(n.type) ? n.type : isPw(n) ? "password box" : "text box") : /^(link|menuitem|tab|checkbox|option)$/.test(role) ? role : "";
        if (act) {
          flush();
          const i = k.els.push(n) - 1;
          let extra = "";
          if (/^(checkbox|radio)$/.test(act)) extra = (n.checked || n.getAttribute("aria-checked") === "true") ? " (on)" : " (off)";
          else if (act === "choice") extra = " = " + clean(n.selectedOptions[0] && n.selectedOptions[0].text) + " (options: " + [...n.options].map(o => clean(o.text)).join(" | ") + ")";
          else if (act === "text box" && !k.filled.has(n)) { const v = clean(n.value || (n.isContentEditable ? n.innerText : "")); if (v) extra = sensitiveValue(n, v) ? " (entered by the user)" : " = " + v; }
          else if (act === "text box") extra = " (filled in by 1Key)";
          out.push("[" + i + "] " + act + ' "' + (act === "text box" && n.isContentEditable ? clean(n.getAttribute("aria-label")) : label(n)) + '"' + extra);
          return;
        }
        const b = block.test(tag), h = /^H[1-6]$/.test(tag);
        if (b) flush();
        if (tag === "TD" || tag === "TH") line += " | ";
        for (const c of tag === "SLOT" && n.assignedNodes().length ? n.assignedNodes() : (n.shadowRoot || n).childNodes) walk(c);
        if (b) flush(h ? "#".repeat(+tag[1]) + " " : "");
        return;
      }
      for (const c of n.childNodes) walk(c);
    };
    if (document.body) walk(document.body);
    flush();
    // Everything is returned: 1Key removes the login first and only then
    // splits long pages, so no part can start in the middle of it.
    const text = out.join("\n"), most = 600000;
    return { url: location.href, title: document.title.normalize("NFC"), text: text.normalize("NFC").slice(0, most), cut: text.length > most };
  };
  const at = i => { const e = k.els[i]; return e && e.isConnected ? e : null; };
  k.click = i => {
    const e = at(i); if (!e) return "gone";
    if (e.tagName === "A") { if (!/^https?:$/.test(e.protocol)) return "refused"; e.removeAttribute("target"); }
    e.scrollIntoView({ block: "center" }); e.click(); return "ok";
  };
  k.type = (i, v, enter) => {
    const e = at(i); if (!e) return "gone";
    if (e.tagName === "INPUT" && (isPw(e) || k.filled.has(e))) return "refused";
    if (e.tagName === "SELECT") {
      const o = [...e.options].find(o => clean(o.text) === clean(v)) || [...e.options].find(o => o.value === v);
      if (!o) return "no-option";
      e.value = o.value; e.dispatchEvent(new Event("input", { bubbles: true })); e.dispatchEvent(new Event("change", { bubbles: true })); return "ok";
    }
    k.touched = true;
    e.focus();
    if (e.isContentEditable) { document.execCommand("selectAll"); document.execCommand("insertText", false, v); }
    else if ("value" in e) {
      Object.getOwnPropertyDescriptor(e.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype, "value").set.call(e, v);
      e.dispatchEvent(new Event("input", { bubbles: true, composed: true })); e.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    } else return "refused";
    if (enter && e.form) e.form.requestSubmit();
    return "ok";
  };
})()
