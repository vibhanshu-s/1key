// Writes every logo file from one set of outlines, traced from the brand sheet.
//   node website/brand/make.mjs
import fs from "node:fs"; import path from "node:path";
const here = import.meta.dirname, DARK = "#252422", ORANGE = "#eb5e28", PAPER = "#fffcf2";
const P = (...pts) => "M" + pts.map(p => p.map(n => +n.toFixed(2)).join(" ")).join("L") + "Z";
const at = (ox, oy) => (...pts) => P(...pts.map(([x, y]) => [x - ox, y - oy]));
const s = at(441.65, 217.3), w = at(417.55, 644.65);
// The 1 and the K, one line folded into both.
export const symbol = { w: 141.6, h: 120.65,
  main: s([441.65, 245.1], [468.5, 217.3], [495.15, 217.3], [495.15, 266.85], [485.62, 277.77], [485.62, 226.9], [472.3, 226.9], [454.3, 245.55], [472.55, 245.55], [472.55, 324.95], [559.85, 226.9], [529.95, 226.9], [538.4, 217.3], [581.2, 217.3], [531.17, 273.5], [583.25, 337.95], [541.6, 337.95], [515.3, 305.6], [521.75, 298.9], [545.95, 328.1], [562.8, 328.1], [524.8, 280.65], [473.7, 337.95], [462.95, 337.95], [462.95, 255], [441.65, 255]),
  gold: s([529.95, 226.9], [542.05, 226.9], [504.5, 269.5], [504.5, 256.1]) + s([495.15, 266.85], [495.15, 280.05], [485.62, 290.7], [485.62, 277.77]) };
export const word = { w: 189.05, h: 52.5,
  gold: w([417.55, 649.55], [432.2, 644.65], [438.7, 644.65], [438.7, 697.15], [428.85, 697.15], [428.85, 654.45], [419.4, 656.75]),
  main: w([454.95, 644.65], [464.22, 644.65], [464.22, 670.7], [487.95, 644.65], [499.75, 644.65], [478.65, 667.45], [501.05, 697.15], [489, 697.15], [472.2, 674.2], [464.22, 681.9], [464.22, 697.15], [454.95, 697.15])
    + w([510.3, 644.65], [549, 644.65], [549, 653.2], [519.98, 653.2], [519.98, 666.45], [545.66, 666.45], [545.66, 675.05], [519.98, 675.05], [519.98, 688.7], [549.45, 688.7], [549.45, 697.15], [510.3, 697.15])
    + w([556.55, 644.65], [567.7, 644.65], [581.6, 667.9], [595.75, 644.65], [606.6, 644.65], [586.55, 677.5], [586.55, 697.15], [576.9, 697.15], [576.9, 677.5]) };
const g = (o, ink, x = 0, y = 0, k = 1) => `<g transform="translate(${+x.toFixed(2)} ${+y.toFixed(2)}) scale(${+k.toFixed(4)})"><path fill="${ink}" d="${o.main}"/><path fill="${ORANGE}" d="${o.gold}"/></g>`;
const svg = (W, H, body) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${+W.toFixed(2)} ${+H.toFixed(2)}" role="img" aria-label="1Key">${body}</svg>\n`;
const hs = .8324, hw = 1.1105; // sizes in the horizontal lockup, as on the sheet
export const horizontal = ink => svg(symbol.w * hs + 28.8 + word.w * hw, symbol.h * hs, g(symbol, ink, 0, 0, hs) + g(word, ink, symbol.w * hs + 28.8, (symbol.h * hs - word.h * hw) / 2, hw));
export const vertical = ink => svg(word.w, symbol.h + 41.5 + word.h, g(symbol, ink, (word.w - symbol.w) / 2) + g(word, ink, 0, symbol.h + 41.5));
export const alone = ink => svg(symbol.w, symbol.h, g(symbol, ink));
// The program and favicon tile. Small sizes get heavier lines, or they fade away.
export const icon = small => { const k = (small ? .76 : .64) * 256 / symbol.w, m = small ? 5.5 : 0, x = (256 - symbol.w * k) / 2, y = (256 - symbol.h * k) / 2;
  const line = c => m ? ` stroke="${c}" stroke-width="${m}" stroke-linejoin="miter" stroke-miterlimit="3"` : "";
  return svg(256, 256, `<rect width="256" height="256" rx="${small ? 44 : 56}" fill="${DARK}"/><g transform="translate(${x.toFixed(2)} ${y.toFixed(2)}) scale(${k.toFixed(4)})"><path fill="${PAPER}"${line(PAPER)} d="${symbol.main}"/><path fill="${ORANGE}"${line(ORANGE)} d="${symbol.gold}"/></g>`); };
if (process.argv[1] === import.meta.filename) {
  for (const [n, f] of Object.entries({ symbol: alone, "lockup-horizontal": horizontal, "lockup-vertical": vertical })) {
    fs.writeFileSync(path.join(here, `1key-${n}.svg`), f(DARK)); fs.writeFileSync(path.join(here, `1key-${n}-on-dark.svg`), f(PAPER));
  }
  fs.writeFileSync(path.join(here, "1key-icon.svg"), icon(false)); fs.writeFileSync(path.join(here, "1key-icon-small.svg"), icon(true));
}
