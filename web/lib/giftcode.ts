// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The 礼物卡's text backup, made to be read off paper or a photo and typed back (Kevin 2026-11-05: the
// base64 one copied from a photo came back with I as l, O as 0 and | for I, and nothing could say where).
//
// The card's bytes in the bech32 alphabet: lowercase letters and digits with no 1, b, i or o, so what is
// left can't be taken for another (and a typed O, I or 1 is read as the 0 or l it must be). Rows of 38
// characters, each closed by 2 check characters over the row and its number: a slip shows as the row it
// is in. Printed as 8 groups of 5 per row, each row numbered; spaces, row numbers and case don't matter
// when it is typed or pasted back. The bytes end in a CRC-16 of the rest, for a slip a row's check misses.

export const CODE_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const ROW_DATA = 38;
export const ROW_CHARS = ROW_DATA + 2;
const GROUP = 5;
const VALUE: Record<string, number> = Object.fromEntries([...CODE_ALPHABET].map((c, i) => [c, i]));
// What a reader or a scanner makes of the characters the alphabet leaves out, and what a photo's text
// recognition makes of a slashed or dotted 0 (Kevin 2026-11-05: pasted from the card's photo, the 0s were gone).
const READ_AS: Record<string, string> = Object.fromEntries([
  ..."oøθοо⊘∅".split("").map((c) => [c, "0"]),
  ..."i1|ǀιіı¦".split("").map((c) => [c, "l"]),
]);

function polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ GEN[i]) >>> 0;
  }
  return chk;
}

/** The 2 check characters of row `index` (0-based) whose data characters are `data`. */
function rowCheck(index: number, data: number[]): string {
  const p = polymod([index & 31, (index >>> 5) & 31, ...data, 0, 0]) ^ 1;
  return CODE_ALPHABET[(p >>> 5) & 31] + CODE_ALPHABET[p & 31];
}

function crc16(bytes: Uint8Array): number {
  let crc = 0xffff;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

/** The bytes as rows of the code, each with its check characters, no spaces. */
export function encodeCode(bytes: Uint8Array): string[] {
  const crc = crc16(bytes);
  const all = new Uint8Array(bytes.length + 2);
  all.set(bytes);
  all[bytes.length] = crc >>> 8;
  all[bytes.length + 1] = crc & 0xff;
  const values: number[] = [];
  let acc = 0, bits = 0;
  for (const b of all) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) values.push((acc >>> (bits -= 5)) & 31);
    acc &= (1 << bits) - 1;
  }
  if (bits) values.push((acc << (5 - bits)) & 31);
  const rows: string[] = [];
  for (let i = 0; i * ROW_DATA < values.length; i++) {
    const data = values.slice(i * ROW_DATA, (i + 1) * ROW_DATA);
    rows.push(data.map((v) => CODE_ALPHABET[v]).join("") + rowCheck(i, data));
  }
  return rows;
}

/** A row as it is printed: groups of 5. */
export const codeGroups = (row: string) => row.match(new RegExp(`.{1,${GROUP}}`, "g"))?.join(" ") ?? "";

/** One row as typed: full-width characters (a Chinese keyboard's ０) as plain ones, lowercase, O and I read as the 0 and l they must be, everything else dropped. */
export function normalizeRow(text: string): string {
  let out = "";
  for (const ch of text.normalize("NFKC").toLowerCase()) {
    const c = READ_AS[ch] ?? ch;
    if (c in VALUE) out += c;
  }
  return out;
}

/** A row's number at the start of a line ("01  5fery …"), also as a photo's text recognition reads it (O1, 0l). */
export const ROW_NO = /^\s*[\dOoØøθIl|]{1,2}(?=[\s.:、])/;

/** Not the card's own words copied along with the code (its 「文字备份（共 11 行）：… satsworld.io/capsule/gift …」
 * line): no Chinese and no web address, whose letters would otherwise be read as a row of the code. */
export const isCodeLine = (line: string) => !/[\u3400-\u9fff\uff00-\uffef]|[a-z0-9-]+\.[a-z]{2,}\/|text backup/i.test(line);

/** The code's characters from text typed, pasted or read off a photo: the row numbers at the start of
 * a line ("01  5fery …") are left out, then everything is normalized. */
export const normalizeCode = (text: string) =>
  text
    .split(/\r?\n/)
    .filter(isCodeLine)
    .map((line) => normalizeRow(line.replace(ROW_NO, "")))
    .join("");

export type RowState = "empty" | "ok" | "bad" | "typing";

/** A row on its own, as it is typed: right, wrong, or (the last row, still short) not done yet. */
export function rowState(index: number, text: string, last: boolean): RowState {
  const row = normalizeRow(text);
  if (!row) return "empty";
  if (row.length > ROW_CHARS) return "bad";
  const ok = row.length >= 3 && rowCheck(index, [...row.slice(0, -2)].map((c) => VALUE[c])) === row.slice(-2);
  if (ok && (row.length === ROW_CHARS || last)) return "ok";
  return row.length < ROW_CHARS && last ? "typing" : "bad";
}

export type CodeRead = { bytes: Uint8Array } | { badRows: number[] };

/** The bytes back from the code, or the rows (0-based) that don't check; null for text that isn't one. */
export function decodeCode(text: string): CodeRead | null {
  // Typed or pasted line by line, each line is a row, so a character left out shows in its own row
  // rather than shifting every row after it; on one line (a link, or no breaks) it is cut every 40.
  const lines = text.split(/\r?\n/).map((l) => normalizeCode(l)).filter(Boolean);
  const chars = lines.join("");
  if (chars.length < 3) return null;
  const rows: string[] = [];
  if (lines.length > 1) rows.push(...lines);
  else for (let i = 0; i < chars.length; i += ROW_CHARS) rows.push(chars.slice(i, i + ROW_CHARS));
  const badRows = rows.flatMap((r, i) => (r.length >= 3 && rowCheck(i, [...r.slice(0, -2)].map((c) => VALUE[c])) === r.slice(-2) ? [] : [i]));
  if (badRows.length) return { badRows };
  const values = rows.flatMap((r) => [...r.slice(0, -2)].map((c) => VALUE[c]));
  const out: number[] = [];
  let acc = 0, bits = 0;
  for (const v of values) {
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((acc >>> (bits -= 8)) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  if (bits >= 5 || acc !== 0 || out.length < 3) return { badRows: [rows.length - 1] };
  const bytes = Uint8Array.from(out.slice(0, -2));
  if (crc16(bytes) !== ((out[out.length - 2] << 8) | out[out.length - 1])) return { badRows: rows.map((_, i) => i) };
  return { bytes };
}

/** The bytes of the leading rows that are full and check, as far as they go: enough, after a row or two,
 * to tell how long the whole code is (lib/gift.ts codeRows). */
export function leadingBytes(rows: string[]): Uint8Array {
  const values: number[] = [];
  for (let i = 0; i < rows.length; i++) {
    const r = normalizeRow(rows[i]);
    if (r.length !== ROW_CHARS || rowCheck(i, [...r.slice(0, -2)].map((c) => VALUE[c])) !== r.slice(-2)) break;
    values.push(...[...r.slice(0, -2)].map((c) => VALUE[c]));
  }
  const out: number[] = [];
  let acc = 0, bits = 0;
  for (const v of values) {
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((acc >>> (bits -= 8)) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  return Uint8Array.from(out);
}

/** How many rows a code of `bytes` bytes (the CRC not counted) takes. */
export const rowsFor = (bytes: number) => Math.ceil(Math.ceil(((bytes + 2) * 8) / 5) / ROW_DATA);
