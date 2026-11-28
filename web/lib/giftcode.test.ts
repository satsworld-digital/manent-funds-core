// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import assert from "node:assert/strict";
import { test } from "node:test";

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hex } from "@scure/base";

import { codeRows, packTimelock, timelockCode, timelockFromHash, unpackTimelock, xonlyOf, type Timelock } from "./gift.ts";
import { codeGroups, decodeCode, encodeCode, leadingBytes, normalizeRow, ROW_CHARS, rowState } from "./giftcode.ts";

const GK = secp256k1.utils.randomSecretKey();
const SK = secp256k1.utils.randomSecretKey();
const base: Timelock = {
  v: 1, net: "signet", c: "WSawX-Jf3kl", to: "18 岁的你", h: 329_517, a: 50_000, r: true,
  rk: hex.encode(xonlyOf(GK)), sk: hex.encode(xonlyOf(SK)), gk: hex.encode(GK),
  b: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", d: 12_345_678, s: "", t: "ab".repeat(32), ct: null, rb: 52_560,
};
// 只给收信人: the 礼物钥匙 locked under the password (its bytes don't matter here, only their length).
const locked: Timelock = { ...base, gk: null, ek: "A".repeat(106), pw: 1, live: true };

test("a card goes into the code and back, the sealer's address and the commit left out", () => {
  for (const x of [base, locked, { ...base, r: false, sk: null, rb: undefined, t: null }]) {
    const rows = timelockCode(x);
    assert.ok(rows.every((r, i) => r.length === ROW_CHARS || i === rows.length - 1));
    const back = unpackTimelock(rows.join("\n"));
    const want = Object.fromEntries(Object.entries(x).filter(([, v]) => v !== undefined));
    assert.deepEqual(back, want);
    assert.deepEqual(timelockFromHash(`#g=${rows.join("")}`), want);
  }
  // Much shorter than the base64 card it replaces.
  assert.ok(timelockCode(locked).join("").length < packTimelock(locked).length * 0.6);
});

test("the code reads back as typed off paper or a photo", () => {
  const rows = timelockCode(locked);
  // Numbered rows in groups, upper case, O for 0, I for l, stray punctuation.
  const typed = rows.map((r, i) => `${String(i + 1).padStart(2, "0")}  ${codeGroups(r).toUpperCase().replace(/0/g, "O").replace(/L/g, "I")} .,`).join("\n");
  assert.ok(unpackTimelock(typed));
  // One wrong character: the page names its row, the others are fine.
  const slip = rows.map((r, i) => (i === 2 ? r.slice(0, 7) + (r[7] === "q" ? "p" : "q") + r.slice(8) : r)).join("\n");
  assert.deepEqual(decodeCode(slip), { badRows: [2] });
  assert.equal(unpackTimelock(slip), null);
  // A character left out stays in its row.
  const short = rows.map((r, i) => (i === 4 ? r.slice(1) : r)).join("\n");
  assert.deepEqual(decodeCode(short), { badRows: [4] });
  // The old base64 card still opens.
  assert.deepEqual(unpackTimelock(packTimelock(base)), base);
});

test("a row is judged on its own as it is typed", () => {
  const rows = encodeCode(Uint8Array.from({ length: 120 }, (_, i) => i));
  assert.equal(rowState(0, rows[0], false), "ok");
  assert.equal(rowState(1, rows[0], false), "bad"); // its number is in its check
  assert.equal(rowState(0, rows[0].slice(0, 20), true), "typing");
  assert.equal(rowState(0, rows[0].slice(0, 20), false), "bad");
  const last = rows.length - 1;
  assert.equal(rowState(last, rows[last], true), "ok");
  assert.equal(rowState(0, "", false), "empty");
  assert.equal(normalizeRow("O I 1 B"), "0ll");
  assert.equal(normalizeRow("０ｇｕ４ｙ"), "0gu4y");
  // A slashed or dotted 0 and an l as a photo's text recognition reads them.
  assert.equal(normalizeRow("8wrØr ØNPSG θgu4y dkj9| ǀnkly"), "8wr0r0npsg0gu4ydkj9llnkly");
});

test("the first two rows tell how many rows the card has", () => {
  const rows = timelockCode(locked);
  assert.equal(codeRows(leadingBytes(rows.slice(0, 2))), rows.length);
  assert.equal(codeRows(leadingBytes(rows)), rows.length);
  assert.equal(codeRows(leadingBytes(rows.slice(0, 2).map(codeGroups))), rows.length);
  const plain = timelockCode(base);
  assert.equal(codeRows(leadingBytes(plain.slice(0, 2))), plain.length);
  assert.equal(codeRows(leadingBytes([])), null);
});

test("the card's own label copied along with the code is left out", () => {
  const rows = timelockCode(locked);
  const copied = ["无法扫描二维码时，打开 satsworld.io/capsule/gift 输入或粘贴，空格可省略", "文字备份（共 11 行）：", ...rows.map((r, i) => `${String(i + 1).padStart(2, "0")}  ${codeGroups(r)}`)].join("\n");
  assert.ok(unpackTimelock(copied));
  assert.ok(unpackTimelock(["If the QR won't scan, open satsworld.io/capsule/gift and type or paste the backup", "Text backup (11 rows):", ...rows].join("\n")));
  // Read off a photo, the row numbers too can come back as O1 or 0l.
  assert.ok(unpackTimelock(rows.map((r, i) => `${String(i + 1).padStart(2, "0").replace("0", "O")}  ${codeGroups(r).replace(/0/g, "Ø")}`).join("\n")));
});
