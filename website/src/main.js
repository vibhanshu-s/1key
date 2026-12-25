"use strict";
const calm = matchMedia("(prefers-reduced-motion: reduce)");
// Lists that show one picture each: Windows and Linux.
for (const list of document.querySelectorAll('[role="tablist"]')) {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  const panel = t => document.getElementById(t.getAttribute("aria-controls"));
  // The Windows screens lie one behind the other, so none of them is taken away.
  const deck = list.closest("#windows") && panel(tabs[0]).parentElement;
  if (deck) deck.classList.add("deck");
  const pick = (tab, focus) => {
    const first = tabs.indexOf(tab);
    tabs.forEach((t, i) => {
      const on = t === tab;
      t.setAttribute("aria-selected", on);
      t.tabIndex = on ? 0 : -1;
      if (deck) {
        panel(t).dataset.at = (i - first + tabs.length) % tabs.length;
        panel(t).setAttribute("aria-hidden", !on);
      } else panel(t).hidden = !on;
    });
    if (focus) tab.focus();
  };
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => pick(t));
    if (deck) panel(t).addEventListener("click", () => pick(t));
    t.addEventListener("keydown", e => {
      const to = { ArrowDown: i + 1, ArrowRight: i + 1, ArrowUp: i - 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      pick(tabs[(to + tabs.length) % tabs.length], true);
    });
  });
  pick(tabs[0]);
}
const seen = new IntersectionObserver(list => {
  for (const x of list) if (x.isIntersecting) { x.target.classList.add("on"); seen.unobserve(x.target); }
}, { threshold: 0.6 });
document.querySelectorAll(".beats mark").forEach(m => seen.observe(m));
// Things that follow the scroll position. The page itself scrolls as the browser does it; only the pictures trail it a little, so that a
// mouse wheel looks as smooth as a finger. Nothing runs while the page stands still.
const followers = [];
let last = 0, running = false;
const frame = now => {
  const dt = Math.min(Math.max(now - last, 0) / 1000, 0.05);
  last = now;
  let busy = false;
  for (const f of followers) {
    const goal = f.goal(), left = goal - f.at;
    if (f.drawn && Math.abs(left) < 0.0004) { if (f.at !== goal) f.draw(f.at = goal); continue; }
    f.at = f.drawn && !calm.matches ? f.at + left * (1 - Math.exp(-9 * dt)) : goal;
    f.drawn = true;
    f.draw(f.at);
    busy = true;
  }
  running = busy;
  if (busy) requestAnimationFrame(frame);
};
const wake = () => { if (!running) { running = true; last = performance.now(); requestAnimationFrame(frame); } };
const follow = (goal, draw) => followers.push({ goal, draw, at: 0, drawn: false });
const clamp = v => Math.min(1, Math.max(0, v)), smooth = v => v * v * (3 - 2 * v);

// The request. Each screen has one place in space for the opening and for each of the four steps: x and y as a part of the stage, depth in
// pixels, turn in degrees, and how clearly it is seen. The 1Key window waits in the distance until the agent needs it, as the real one does.
const places = {
  term: [[.17, -.05, -380, -24, .8], [.34, -.12, -1700, -24, 0], [.34, -.12, -1700, -24, 0], [.34, -.12, -1700, -24, 0], [.34, -.12, -1700, -24, 0]],
  ask: [[-.07, .01, -60, 14, 1], [.12, -.05, -1000, -12, .5], [0, 0, 0, 0, 1], [.17, -.04, -760, -14, .42], [.3, -.1, -2000, -18, 0]],
  chat: [[0, .9, 260, 0, 0], [0, 0, 0, 0, 1], [.2, -.22, -1100, -14, .4], [.26, -.3, -2000, -14, 0], [.26, -.3, -2000, -14, 0]],
  shop: [[.1, 0, -2200, 0, 0], [.1, 0, -2200, 0, 0], [.1, .02, -2000, 0, 0], [0, 0, 0, 0, 1], [.07, -.27, -620, -8, .5]],
  answer: [[0, .9, 300, 0, 0], [0, .9, 300, 0, 0], [0, .9, 300, 0, 0], [0, .9, 300, 0, 0], [0, .06, 0, 0, 1]],
};
const stage = document.querySelector(".stage");
if (stage) {
  const things = [...stage.querySelectorAll(".thing")].map(el => {
    // What is further away is darker, not see-through: a veil in the colour of the page lies over it.
    const veils = (el.classList.contains("chat") ? [...el.children] : [el]).map(e => { const v = document.createElement("i"); v.className = "veil"; e.append(v); return v; });
    return { el, veils, at: places[el.dataset.thing] };
  });
  const beats = [...document.querySelectorAll(".beats .beat")], plane = stage.querySelector(".plane"), hidden = stage.querySelector("mark");
  document.querySelectorAll(".beats .fig [tabindex]").forEach(e => e.removeAttribute("tabindex"));
  const wide = matchMedia("(min-width: 901px) and (min-height: 620px)");
  let W = 0, H = 0, stops = [];
  const measure = () => {
    W = stage.clientWidth; H = stage.clientHeight;
    const nav = 69, y = scrollY;
    stops = [0, ...beats.map(b => {
      const r = b.getBoundingClientRect();
      return wide.matches ? r.top + y + r.height / 2 - nav - H / 2 : r.top + y - nav - H;
    })];
    for (const t of things) {
      t.el.style.left = Math.round(W * (wide.matches ? .71 : .5) - t.el.offsetWidth / 2) + "px";
      t.el.style.top = Math.round((H - t.el.offsetHeight) / 2) + "px";
    }
  };
  follow(() => {
    let i = 0;
    while (i < stops.length - 2 && scrollY > stops[i + 1]) i++;
    return i + clamp((scrollY - stops[i]) / (stops[i + 1] - stops[i]));
  }, at => {
    const i = Math.min(Math.floor(at), beats.length - 1);
    // Still near each step, so that it can be read; the way lies in between.
    let k = smooth(clamp((at - i - .16) / .68));
    if (calm.matches) k = Math.round(k);
    for (const { el, veils, at: p } of things) {
      const [x, y, z, turn, seen] = p[i].map((v, n) => v + (p[i + 1][n] - v) * k), s = el.style;
      const main = calm.matches ? +(seen === 1) : seen;
      s.opacity = calm.matches ? main : clamp(main * 4);
      for (const v of veils) v.style.opacity = calm.matches ? 0 : (1 - main) * .92;
      s.visibility = main < .01 ? "hidden" : "visible";
      s.zIndex = Math.round(z) + 3000;
      s.transform = calm.matches && i + k > 0 || !(x || y || z || turn) ? "none" : `translate3d(${(x * W * (wide.matches ? 1 : .4)).toFixed(2)}px,${(y * H).toFixed(2)}px,${z.toFixed(1)}px) rotateY(${turn.toFixed(2)}deg)`;
    }
    if (!calm.matches) plane.style.transform = `translateX(${(W * (.52 - .1 * (i + k))).toFixed(1)}px) skewX(-42deg)`;
    hidden.classList.toggle("on", i + k > beats.length - .12);
  });
  new ResizeObserver(() => { measure(); followers[0].drawn = false; wake(); }).observe(stage.parentElement);
  measure();
}
// The film comes up to full width, and at the end the orange bar grows into the last part of the page.
const film = document.querySelector(".screen"), bar = document.querySelector(".grow i");
const rise = (el, from, to) => { const r = el.getBoundingClientRect(); return clamp((innerHeight * from - r.top) / (innerHeight * (from - to))); };
if (film) follow(() => calm.matches ? 1 : rise(film.parentElement, .85, .05), v => { film.style.transform = v > .999 ? "none" : `scale(${(.8 + .2 * smooth(v)).toFixed(4)})`; });
if (bar) follow(() => calm.matches ? 1 : rise(bar.parentElement, .95, .42), v => { bar.style.transform = v > .999 ? "none" : `scale(${(.1 + .9 * smooth(v)).toFixed(4)},${(.14 + .86 * smooth(v)).toFixed(4)})`; });
addEventListener("scroll", wake, { passive: true });
addEventListener("resize", wake);
calm.addEventListener("change", () => { followers.forEach(f => { f.drawn = false; }); wake(); });
wake();

// One answer, two readers. Both are on the page; the buttons lay them over each other, and the bar closes over the key.
const pair = document.querySelector(".pair"), same = document.querySelector(".same");
if (pair) {
  const [api, agent] = pair.children;
  let touched = false;
  const see = who => {
    api.classList.toggle("off", who !== "api");
    agent.classList.toggle("off", who === "api");
    same.querySelectorAll("button").forEach(b => b.setAttribute("aria-pressed", b.dataset.sees === who));
  };
  same.hidden = false;
  pair.classList.add("one");
  see(calm.matches ? "agent" : "api");
  same.addEventListener("click", e => { const b = e.target.closest("button"); if (b) { touched = true; see(b.dataset.sees); } });
  // Seen for the first time, it shows by itself what 1Key does.
  if (!calm.matches) new IntersectionObserver((list, o) => {
    if (list[list.length - 1].isIntersecting) { o.disconnect(); setTimeout(() => { if (!touched && !api.contains(document.activeElement)) see("agent"); }, 900); }
  }, { threshold: 0.6 }).observe(pair);
}
// On Linux, the first button is for Linux. Nothing is sent anywhere.
const first = document.querySelector("[data-get]"), other = document.querySelector("[data-other]");
if (first && /Linux/.test(navigator.userAgent) && !/Android/.test(navigator.userAgent)) {
  first.firstElementChild.textContent = "Download for Linux";
  other.firstElementChild.textContent = "1Key for Windows";
  other.setAttribute("href", "#windows");
}
const still = calm.matches;
// The silent preview plays only while it is on screen. The full video opens over the page.
const loop = document.querySelector(".loop"), pause = document.querySelector("[data-pause]"), player = document.querySelector(".player");
if (loop) {
  const full = player.querySelector("video");
  let wanted = !still, near = false;
  const sync = () => {
    if (wanted && near && !player.open) loop.play().catch(() => {}); else loop.pause();
    pause.setAttribute("aria-label", wanted ? "Pause preview" : "Play preview");
    pause.firstElementChild.className = wanted ? "bars" : "tri";
  };
  if (matchMedia("(max-width: 640px)").matches) loop.poster = "img/intro-tall.jpg";
  pause.hidden = still; // with reduced motion nothing plays by itself, so there is nothing to pause
  pause.addEventListener("click", () => { wanted = !wanted; sync(); });
  new IntersectionObserver(l => { near = l[l.length - 1].isIntersecting; sync(); }, { threshold: 0.2 }).observe(loop);
  // The whole preview opens the video, as well as its button.
  [loop, ...document.querySelectorAll("[data-play]")].forEach(a => a.addEventListener("click", e => {
    e.preventDefault(); player.showModal(); sync(); full.play().catch(() => {});
  }));
  player.addEventListener("close", () => { full.pause(); sync(); });
  player.addEventListener("click", e => { if (e.target === player) player.close(); });
}
