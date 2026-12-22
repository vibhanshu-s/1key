"use strict";
const tabs = [...document.querySelectorAll('[role="tab"]')];
function pick(tab, focus) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", on);
    t.tabIndex = on ? 0 : -1;
    document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
  }
  if (focus) tab.focus();
}
tabs.forEach((t, i) => {
  t.addEventListener("click", () => pick(t));
  t.addEventListener("keydown", e => {
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    pick(tabs[(to + tabs.length) % tabs.length], true);
  });
});
if (tabs.length) pick(tabs[0]);
const seen = new IntersectionObserver(list => {
  for (const x of list) if (x.isIntersecting) { x.target.classList.add("on"); seen.unobserve(x.target); }
}, { threshold: 0.6 });
document.querySelectorAll("mark").forEach(m => seen.observe(m));
const pairs = new IntersectionObserver(list => {
  for (const x of list) if (x.isIntersecting) { x.target.classList.add("on"); pairs.unobserve(x.target); }
}, { threshold: 0.35 });
document.querySelectorAll(".pair").forEach(p => pairs.observe(p));
// Setup on a wide screen: the app window stays in place and changes with the step being read.
const steps = [...document.querySelectorAll(".rail > li")];
if (steps.length) {
  const stage = document.createElement("div");
  stage.className = "stage";
  stage.setAttribute("aria-hidden", "true");
  const shots = steps.map(s => { const p = s.querySelector("picture").cloneNode(true), i = p.querySelector("img"); i.alt = ""; stage.append(p); return i; });
  document.querySelector(".walk").append(stage);
  const turn = n => [steps, shots].forEach(l => l.forEach((e, i) => e.classList.toggle("on", i === n)));
  turn(0);
  const mid = new IntersectionObserver(list => {
    for (const x of list) if (x.isIntersecting) turn(steps.indexOf(x.target));
  }, { rootMargin: "-50% 0px -50% 0px" });
  steps.forEach(s => mid.observe(s));
}

// Lines that complete themselves. Every letter is laid out from the start, so nothing below moves.
const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
const typed = new IntersectionObserver(list => {
  for (const x of list) {
    const opening = x.target.tagName === "H1";
    if (x.isIntersecting) { type(x.target); if (opening) continue; }
    // Scrolled past, or opened part-way down the page: the opening line is complete at once, so the video below never waits for it.
    else if (opening) x.target.classList.add("typed");
    else continue;
    typed.unobserve(x.target);
  }
}, { threshold: 0.5, rootMargin: "-68px 0px 0px" }); // what the top bar covers does not count as seen
document.querySelectorAll("[data-type]").forEach(el => {
  if (still) return el.classList.add("typed");
  const text = el.textContent;
  el.setAttribute("aria-label", text);
  el.textContent = "";
  for (const word of text.split(" ")) {
    const w = document.createElement("span");
    w.className = "word";
    w.setAttribute("aria-hidden", "true");
    for (const ch of word) { const l = document.createElement("span"); l.className = "ch"; l.textContent = ch; w.append(l); }
    el.append(w, " ");
    if (el.tagName === "H1" && word === "in.") el.append(document.createElement("br"));
  }
  el.classList.add("split");
  typed.observe(el);
});
function type(el) {
  if (el.querySelector(".in")) return;
  const letters = [...el.querySelectorAll(".ch")], pace = Math.min(46, 2600 / letters.length);
  const caret = document.createElement("i");
  caret.className = "caret";
  let n = 0, start;
  (function step(now) {
    start ??= now;
    const to = Math.min(letters.length, Math.floor((now - start) / pace) + 1);
    while (n < to) letters[n++].classList.add("in");
    letters[n - 1].after(caret);
    if (n < letters.length) return requestAnimationFrame(step);
    el.classList.add("typed");
    setTimeout(() => caret.remove(), 900);
  })(performance.now());
}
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
