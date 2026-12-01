// Generates app/src-tauri/icons/icon.ico without any image-library dependency.
// Design: dark navy rounded square + cyan "D" glyph, supersampled anti-aliasing.
// Usage: node scripts/gen-icon.mjs

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "app", "src-tauri", "icons", "icon.ico");
const SIZES = [16, 24, 32, 48, 64, 128, 256];
const SS = 3; // supersampling factor

const BG = [11, 18, 32]; // #0B1220
const FG = [56, 189, 248]; // #38BDF8

function insideRoundedRect(px, py, s, r) {
  if (px < 0 || py < 0 || px > s || py > s) return false;
  const cx = Math.min(Math.max(px, r), s - r);
  const cy = Math.min(Math.max(py, r), s - r);
  const dx = px - cx;
  const dy = py - cy;
  return dx * dx + dy * dy <= r * r;
}

function insideIcon(px, py, s) {
  if (!insideRoundedRect(px, py, s, s * 0.2)) return false;
  // "D" glyph: left stem + right bowl.
  const stem =
    px >= s * 0.24 && px <= s * 0.4 && py >= s * 0.26 && py <= s * 0.74;
  const cx = s * 0.4;
  const cy = s * 0.5;
  const dist = Math.hypot(px - cx, py - cy);
  const bowl = px >= cx && dist <= s * 0.24 && dist >= s * 0.115;
  return stem || bowl;
}

function renderRGBA(size) {
  const rgba = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let hits = 0;
      for (let dy = 0; dy < SS; dy++) {
        for (let dx = 0; dx < SS; dx++) {
          const px = x + (dx + 0.5) / SS;
          const py = y + (dy + 0.5) / SS;
          if (insideIcon(px, py, size)) hits++;
        }
      }
      const cov = hits / (SS * SS);
      // Blend FG over BG by coverage; outside coverage, BG stays opaque.
      const [br, bg, bb] = BG;
      const [gr, gg, gb] = FG;
      const r = Math.round(br + (gr - br) * cov);
      const g = Math.round(bg + (gg - bg) * cov);
      const b = Math.round(bb + (gb - bb) * cov);
      const i = (y * size + x) * 4;
      rgba[i] = b; // BGRA for ICO XOR data
      rgba[i + 1] = g;
      rgba[i + 2] = r;
      rgba[i + 3] = 255;
    }
  }
  return rgba;
}

function encodeBmpIcoImage(size, rgba) {
  const header = Buffer.alloc(40);
  header.writeUInt32LE(40, 0); // biSize
  header.writeInt32LE(size, 4); // biWidth
  header.writeInt32LE(size * 2, 8); // biHeight (XOR + AND)
  header.writeUInt16LE(1, 12); // biPlanes
  header.writeUInt16LE(32, 14); // biBitCount
  header.writeUInt32LE(0, 16); // biCompression = BI_RGB
  const maskRow = Math.ceil(size / 32) * 4;
  const maskSize = maskRow * size;
  header.writeUInt32LE(size * size * 4 + maskSize, 20); // biSizeImage

  const xor = Buffer.alloc(size * size * 4);
  // Bottom-up rows.
  for (let y = 0; y < size; y++) {
    const srcRow = size - 1 - y;
    rgba.copy(xor, y * size * 4, srcRow * size * 4, (srcRow + 1) * size * 4);
  }
  const mask = Buffer.alloc(maskSize, 0); // fully opaque
  return Buffer.concat([header, xor, mask]);
}

function buildIco() {
  const images = SIZES.map((size) => ({ size, data: encodeBmpIcoImage(size, renderRGBA(size)) }));
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2); // icon
  header.writeUInt16LE(images.length, 4);

  const entries = [];
  let offset = 6 + images.length * 16;
  for (const img of images) {
    const e = Buffer.alloc(16);
    e.writeUInt8(img.size >= 256 ? 0 : img.size, 0); // width
    e.writeUInt8(img.size >= 256 ? 0 : img.size, 1); // height
    e.writeUInt8(0, 2); // colors
    e.writeUInt8(0, 3); // reserved
    e.writeUInt16LE(1, 4); // planes
    e.writeUInt16LE(32, 6); // bpp
    e.writeUInt32LE(img.data.length, 8);
    e.writeUInt32LE(offset, 12);
    offset += img.data.length;
    entries.push(e);
  }
  return Buffer.concat([header, ...entries, ...images.map((i) => i.data)]);
}

mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, buildIco());
console.log(`wrote ${OUT} (${SIZES.join(", ")})`);
