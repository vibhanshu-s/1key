(() => {
  // Runs in an isolated world: the site's own scripts cannot see or change it.
  if (globalThis.__k) return;
  const k = globalThis.__k = { els: [], filled: new WeakSet() };
  const roots = r => [r, ...[...r.querySelectorAll("*")].filter(e => e.shadowRoot).flatMap(e => roots(e.shadowRoot))];
  const all = sel => roots(document).flatMap(r => [...r.querySelectorAll(sel)]);
  const shown = e => { const s = getComputedStyle(e), b = e.getBoundingClientRect(); return s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) !== 0 && b.width > 1 && b.height > 1; };
  const clean = t => (t || "").replace(/\s+/g, " ").trim();
  const label = e => clean(e.getAttribute("aria-label") || (e.labels && e.labels[0] && e.labels[0].innerText) || e.placeholder || e.innerText || e.title || e.alt || (e.type === "submit" && e.value) || e.name);
  const set = (e, v) => {
    k.filled.add(e);
    e.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, v);
    e.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    e.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  };
  const fields = () => all("input").filter(e => shown(e) && !e.disabled && !e.readOnly);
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
  const word = /^(sign ?in|log ?in|log ?on|continue|next|anmelden|weiter|connexion|se connecter|suivant|entrar|iniciar|continuar|acceder|accedi)\b/i;
  const scopeOf = e => e.form || e.closest("section,main,dialog,div[role=dialog]") || document;
  // Buttons that start another kind of sign-in, such as "Continue with Google".
  const elsewhere = /\b(google|apple|microsoft|github|gitlab|facebook|linkedin|twitter|amazon|slack|okta|sso|saml|passkey|qr|phone|face id|touch id)\b|sign ?up|register|create|forgot|reset|subscri|newsletter/i;
  const exact = /^(sign ?in|log ?in|log ?on|anmelden|connexion|se connecter|iniciar sesi.n|acceder|entrar|accedi)$/i;
  const buttonFor = e => {
    const bs = [...scopeOf(e).querySelectorAll("button,input[type=submit],[role=button]")].filter(b => shown(b) && !b.disabled && !elsewhere.test(label(b)));
    const after = bs.filter(b => e.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    for (const list of [after, bs])
      for (const ok of [b => exact.test(label(b)), b => b.type === "submit" && word.test(label(b)), b => word.test(label(b))]) {
        const b = list.find(ok);
        if (b) return b;
      }
    return isPw(e) && e.form ? (after.find(b => b.type === "submit") || bs.find(b => b.type === "submit")) : undefined;
  };
  // A form is used only if it sends the login to this website, and nothing
  // else in it already has content (such as the address of another server).
  // The saved username itself, shown again on a second step, is fine.
  const same = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();
  const usable = (e, u) => {
    const f = e.form, b = buttonFor(e);
    if (f && !toSameSite(f.getAttribute("action"), f.getAttribute("method"))) return false;
    if (b && (b.hasAttribute("formaction") || b.hasAttribute("formmethod")) && !toSameSite(b.getAttribute("formaction"), b.getAttribute("formmethod"))) return false;
    const others = (f ? [...f.elements] : fields()).filter(x => textual(x) && x !== u && x !== e && x.value && !k.filled.has(x) && !(k.user && same(x.value, k.user)));
    return !others.length;
  };

  // A form that is about a newsletter and nowhere about signing in.
  const newsletter = e => { const s = scopeOf(e), t = s === document ? "" : s.innerText || ""; return /subscribe to|newsletter|mailing list|updates by/i.test(t) && !/sign ?in|log ?in|password/i.test(t); };

  // One uninterrupted step: check the site, find the fields, fill them.
  k.fill = (origin, user, pass, userDone) => {
    if (location.origin !== origin) return { state: "elsewhere", at: location.origin };
    k.user = user;
    const fs = fields(), pws = fs.filter(isPw);
    if (pws.length > 1) return { state: "not-sign-in" };
    const pw = pws[0];
    const send = e => { const f = e.form; if (f && !f.hasAttribute("method")) f.setAttribute("method", "post"); k.last = e; };
    if (pw) {
      const scope = fs.filter(e => isText(e) && (!pw.form || e.form === pw.form) && (pw.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_PRECEDING || e.getRootNode() !== pw.getRootNode()));
      const u = scope.filter(userish).pop() || scope.pop();
      if (!usable(pw, u)) return { state: "not-sign-in" };
      if (u && user && !userDone) set(u, user);
      set(pw, pass);
      send(pw);
      return { state: "password" };
    }
    if (userDone) return { state: "waiting" };
    if (!user) return { state: "no-form" };
    const u = fs.find(e => isText(e) && userish(e) && buttonFor(e) && usable(e, e) && !/subscri|newsletter|updates by|mailing/i.test(label(e)) && !newsletter(e));
    if (!u) return { state: "no-form" };
    set(u, user);
    send(u);
    return { state: "user" };
  };
  k.submit = origin => {
    const e = k.last;
    if (location.origin !== origin || !e || !e.isConnected || !usable(e, null)) return false;
    const b = buttonFor(e);
    if (b) b.click(); else if (e.form) e.form.requestSubmit(); else return false;
    return true;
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
  k.wipe = () => { k.user = ""; for (const e of all("input")) if (k.filled.has(e) && e.value) set(e, ""); };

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
