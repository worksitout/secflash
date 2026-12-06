// Draws the add-on's store icon, images/icon.png (128 x 128), from the shapes of the web app's
// web/public/brand/secflash-icon.svg: the yellow shield with its black outline and the black bolt.
// The VS Code store needs a PNG; this keeps it reproducible without an image library.
// Uses: node:zlib, node:fs. Used by: npm run icon (run by hand when the logo changes).
import { deflateSync } from 'node:zlib';
import { writeFileSync } from 'node:fs';

const SIZE = 128;
const SAMPLES = 4; // per side, per pixel
const VIEW = { x: 22, y: 20, w: 156, h: 156 }; // the SVG's viewBox
const SCALE = 0.82; // translate(100 100) scale(0.82) translate(-100 -100)
const YELLOW = [0xff, 0xe6, 0x00];
const BLACK = [0x0a, 0x0a, 0x0a];

function cubic(p0, p1, p2, p3, steps = 40) {
  const out = [];
  for (let i = 1; i <= steps; i++) {
    const t = i / steps, u = 1 - t;
    out.push([
      u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0],
      u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1],
    ]);
  }
  return out;
}

// M100 18 L162 38 V94 C162 136 134 162 100 178 C66 162 38 136 38 94 V38 Z
const shield = [[100, 18], [162, 38], [162, 94],
  ...cubic([162, 94], [162, 136], [134, 162], [100, 178]),
  ...cubic([100, 178], [66, 162], [38, 136], [38, 94]),
  [38, 38]];
const bolt = [[112, 46], [70, 108], [96, 108], [86, 154], [132, 86], [106, 86], [120, 46]];

function inside(poly, x, y) {
  let hit = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i], [xj, yj] = poly[j];
    if ((yi > y) !== (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) hit = !hit;
  }
  return hit;
}

function edgeDistance(poly, x, y) {
  let best = Infinity;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [ax, ay] = poly[j], [bx, by] = poly[i];
    const dx = bx - ax, dy = by - ay;
    const t = Math.max(0, Math.min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy || 1)));
    best = Math.min(best, Math.hypot(x - ax - t * dx, y - ay - t * dy));
  }
  return best;
}

/** The colour at a point in the shapes' own coordinates, or null for none. */
function colourAt(x, y) {
  if (inside(bolt, x, y) || edgeDistance(bolt, x, y) <= 0.75) return BLACK;
  if (edgeDistance(shield, x, y) <= 3.5) return BLACK;
  if (inside(shield, x, y)) return YELLOW;
  return null;
}

const rows = [];
for (let py = 0; py < SIZE; py++) {
  const row = Buffer.alloc(1 + SIZE * 4); // filter byte 0, then RGBA
  for (let px = 0; px < SIZE; px++) {
    let r = 0, g = 0, b = 0, a = 0;
    for (let sy = 0; sy < SAMPLES; sy++) {
      for (let sx = 0; sx < SAMPLES; sx++) {
        const ux = VIEW.x + ((px + (sx + 0.5) / SAMPLES) / SIZE) * VIEW.w;
        const uy = VIEW.y + ((py + (sy + 0.5) / SAMPLES) / SIZE) * VIEW.h;
        const c = colourAt((ux - 100) / SCALE + 100, (uy - 100) / SCALE + 100);
        if (c) { r += c[0]; g += c[1]; b += c[2]; a += 1; }
      }
    }
    const o = 1 + px * 4;
    if (a) { row[o] = Math.round(r / a); row[o + 1] = Math.round(g / a); row[o + 2] = Math.round(b / a); }
    row[o + 3] = Math.round((a / (SAMPLES * SAMPLES)) * 255);
  }
  rows.push(row);
}

const CRC = new Int32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c;
});
function crc32(buf) {
  let c = -1;
  for (const byte of buf) c = CRC[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}
const header = Buffer.alloc(13);
header.writeUInt32BE(SIZE, 0); header.writeUInt32BE(SIZE, 4);
header[8] = 8; header[9] = 6; // 8 bits, RGBA
const png = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  chunk('IHDR', header),
  chunk('IDAT', deflateSync(Buffer.concat(rows))),
  chunk('IEND', Buffer.alloc(0)),
]);
writeFileSync(new URL('../images/icon.png', import.meta.url), png);
console.log(`images/icon.png, ${png.length} bytes`);
