#!/usr/bin/env node
// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// PRIVATE REVIEW CANDIDATE: independent Manent claim/refund/letter reader.
// Node >=22.22.0. npm ci --ignore-scripts
// node web/scripts/claim-gift.mjs --request-stdin < /secure/location/request.json
// Default: signed transaction only, no broadcast. Explicit --broadcast sends it.
// Request fields and backup requirements: docs/RECOVERY.md.
// Never put keys, cards or passwords in command-line arguments or shell history.
// The reference/original script is provenance only, not the supported entrypoint.

import { writeFileSync, readFileSync } from "node:fs";

import { schnorr } from "@noble/curves/secp256k1.js";
import { base64urlnopad, hex, utf8 } from "@scure/base";
import * as btc from "@scure/btc-signer";
import { buildSweep, sweepPlan, validateSweepFeeRate } from "../lib/gift.ts";

const ESPLORA = { signet: "https://mempool.space/signet/api", testnet: "https://mempool.space/testnet/api", testnet4: "https://mempool.space/testnet4/api", mainnet: "https://mempool.space/api" };
// The refund leaf's delay after H: the card says (rb), or it is one of these (lib/gift.ts REFUND_SPANS).
const REFUND_SPANS = [52_560, 262_800];
const OPTS = { allowUnknownOutputs: true, allowUnknownInputs: true, disableScriptCheck: true };

// Candidate-only interface: secrets are read from stdin, never process arguments.
const die = (msg) => (console.error(msg), process.exit(1));
const cli = process.argv.slice(2);
if (!cli.includes("--request-stdin") || cli.some(x => !["--request-stdin", "--broadcast"].includes(x)))
  die("Use --request-stdin [--broadcast]; provide a private JSON request through stdin, not secret command-line arguments.");
let request;
try {
  const raw = readFileSync(0, "utf8");
  if (raw.length > 1048576) die("request too large");
  request = JSON.parse(raw);
} catch { die("invalid JSON request"); }
if (!request || typeof request.card !== "string" || !request.card) die("request.card is required");
if (!["claim", "refund", "letter"].includes(request.action)) die("action must be claim, refund or letter");
const values = { "--to": request.destination, "--esplora": request.esplora, "--fee-rate": request.feeRate,
  "--key": request.key, "--password": request.password, "--server-half": request.serverHalf };
const flag = name => name === "--refund" ? request.action === "refund" : name === "--letter" ? request.action === "letter" : name === "--dry-run" ? !cli.includes("--broadcast") : false;
const opt = name => values[name] == null ? null : String(values[name]);
const input = request.card;

// The 时间锁, alone or after #g= in a link: base64url of a JSON object (lib/gift.ts Timelock, the first
// cards), or the code printed as numbered rows (lib/giftcode.ts, lib/gift.ts timelockBytes).
const packed = (input.match(/[#&]g=([A-Za-z0-9_-]+)/) ?? [, input])[1];
const x = packed.replace(/\s+/g, "").startsWith("eyJ") ? JSON.parse(utf8.encode(base64urlnopad.decode(packed.replace(/\s+/g, "")))) : fromCode(packed);

function fromCode(text) {
  const A = "qpzry9x8gf2tvdw0s3jn54khce6mua7l", READ_AS = Object.fromEntries([..."oøθοо⊘∅"].map((c) => [c, "0"]).concat([..."i1|ǀιіı¦"].map((c) => [c, "l"])));
  const norm = (l) => [...l.normalize("NFKC").toLowerCase()].map((c) => READ_AS[c] ?? c).filter((c) => A.includes(c)).join("");
  const lines = text.split(/\r?\n/).map((l) => norm(l.replace(/^\s*[\dOoØøθIl|]{1,2}(?=[\s.:、])/, ""))).filter(Boolean);
  const rows = lines.length > 1 ? lines : (lines[0] ?? "").match(/.{1,40}/g) ?? [];
  const polymod = (vs) => {
    const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let c = 1;
    for (const v of vs) {
      const top = c >>> 25;
      c = (((c & 0x1ffffff) << 5) ^ v) >>> 0;
      for (let i = 0; i < 5; i++) if ((top >>> i) & 1) c = (c ^ G[i]) >>> 0;
    }
    return c;
  };
  const values = [];
  rows.forEach((r, i) => {
    const data = [...r.slice(0, -2)].map((c) => A.indexOf(c));
    const p = polymod([i & 31, (i >>> 5) & 31, ...data, 0, 0]) ^ 1;
    if (A[(p >>> 5) & 31] + A[p & 31] !== r.slice(-2)) die(`row ${i + 1} of the 时间锁 doesn't check: compare it with the card`);
    values.push(...data);
  });
  const b = [];
  let acc = 0, bits = 0;
  for (const v of values) {
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) (b.push((acc >>> (bits -= 8)) & 255), (acc &= (1 << bits) - 1));
  }
  let i = 0;
  const take = (n) => (i + n > b.length - 2 ? die("the 时间锁 is cut short") : Uint8Array.from(b.slice(i, (i += n))));
  const byte = () => take(1)[0];
  const str = () => new TextDecoder().decode(take(byte()));
  const u32 = () => take(4).reduce((n, v) => n * 256 + v, 0);
  const varint = () => {
    let n = 0, mul = 1, v;
    do (v = byte()), (n += (v & 127) * mul), (mul *= 128);
    while (v & 128);
    return n;
  };
  if (byte() !== 2) die("not a Satsworld 时间锁");
  const net = ["signet", "testnet", "testnet4", "mainnet"][byte()], f = byte();
  const c = str(), to = str(), h = u32(), a = varint(), d = u32(), rb = f & 16 ? varint() : undefined;
  const rk = hex.encode(take(32)), sk = f & 32 ? hex.encode(take(32)) : null, gk = f & 64 ? hex.encode(take(32)) : null;
  const ek = f & 128 ? base64urlnopad.encode(take(79)) : undefined, bh = base64urlnopad.encode(take(32)), t = f & 8 ? hex.encode(take(32)) : null;
  return { v: 1, net, c, to, h, a, r: !!(f & 1), rk, sk, gk, ek, b: bh, d, s: "", t, ct: null, live: f & 2 ? true : undefined, pw: f & 4 ? 1 : undefined, rb };
}
if (x.v !== 1 || !ESPLORA[x.net]) die("not a Satsworld 时间锁");
const NET = x.net === "mainnet" ? btc.NETWORK : btc.TEST_NETWORK; // the card's network: bc1 on mainnet, tb1 on the test networks
const esplora = (opt("--esplora") ?? ESPLORA[x.net]).replace(/\/+$/, "");
const get = async (path) => {
  const r = await fetch(esplora + path);
  if (!r.ok) die(`${esplora}${path}: ${r.status} ${await r.text()}`);
  return r;
};

// Rebuild the gift's address from the card alone: the same keys and H always give the same address.
// A card with a refund leaf but no rb may have been sealed with either span: the one whose address
// the reveal (x.t) paid is it, else the one whose address has seen coins (audit 2026-10-28 F6).
const leaf = (h, key) => btc.Script.encode([h, "CHECKLOCKTIMEVERIFY", "DROP", hex.decode(key), "CHECKSIG"]);
const giftWith = (refundBlocks) => {
  const leaves = x.r ? [leaf(x.h, x.rk), leaf(x.h + refundBlocks, x.sk)] : [leaf(x.h, x.rk)];
  const tree = leaves.length === 1 ? { script: leaves[0] } : leaves.map((script) => ({ script }));
  return { refundBlocks, leaves, gift: btc.p2tr(btc.taprootNumsKey(), tree, NET, true) };
};
const candidates = (!x.r ? [0] : x.rb ? [x.rb] : REFUND_SPANS).map(giftWith);
const { refundBlocks: REFUND_BLOCKS, leaves, gift } = await pickSpan(candidates);
console.error(`gift: ${x.a} sats to ${x.to}, locked until block ${x.h} on ${x.net}\naddress: ${gift.address}${x.r ? ` (refund ${REFUND_BLOCKS} blocks after H)` : ""}`);

async function pickSpan(all) {
  if (all.length === 1) return all[0];
  const outputsOf = async txid => {
    if (!/^[0-9a-f]{64}$/i.test(txid ?? "")) die("invalid historical transaction id");
    const raw = (await (await get(`/tx/${txid}/hex`)).text()).trim();
    const tx = btc.Transaction.fromRaw(hex.decode(raw), OPTS);
    if (tx.id !== txid.toLowerCase()) die("historical transaction id mismatch");
    return Array.from({length:tx.outputsLength},(_,i)=>hex.encode(tx.getOutput(i).script));
  };
  if (x.t) {
    const outputs = await outputsOf(x.t);
    const hit = all.filter(c => hex.encode(c.gift.script) === outputs[0]);
    if (hit.length === 1) return hit[0];
    die("cannot determine refund span from the reveal transaction");
  }
  const hits = [];
  for (const candidate of all) {
    const history = await (await get(`/address/${candidate.gift.address}/txs`)).json();
    if (!Array.isArray(history)) die("invalid history response");
    for (const tx of history) {
      if ((await outputsOf(tx.txid)).includes(hex.encode(candidate.gift.script))) { hits.push(candidate); break; }
    }
  }
  if (hits.length !== 1) die("cannot determine refund span: absent or ambiguous history; use the original backup/reveal id");
  return hits[0];
}

if (flag("--letter")) await letter();
else await sweep();

async function sweep() {
  const to = opt("--to") ?? die("--to <address> is needed");
  const refund = flag("--refund");
  const secretHex = opt("--key") ?? (refund ? null : (x.gk ?? (x.ek ? await openGiftKey(x.ek, x.rk, opt("--password")) : null)));
  if (!secretHex) die(refund ? "--refund needs --key <the sender's private key, hex>" : "this gift is locked to a wallet key: pass --key <its private key, hex>");
  const secret = hex.decode(secretHex);
  const lock = refund ? x.h + REFUND_BLOCKS : x.h;
  const script = refund ? leaves[1] : leaves[0];
  if (refund && !x.r) die("this gift has no refund leaf");
  if (hex.encode(schnorr.getPublicKey(secret)) !== (refund ? x.sk : x.rk)) die("that key isn't the one this leaf is locked to");
  const tip = Number(await (await get("/blocks/tip/height")).text());
  if (tip < lock) die(`too early: locked until block ${lock}, the tip is ${tip} (about ${Math.round(((lock - tip) * 10) / 60)} hours to go)`);
  const found = await (await get(`/address/${gift.address}/utxo`)).json();
  if (!found.length) die("nothing at the gift address: claimed already, or never funded");
  const feeRate = Number(opt("--fee-rate") ?? 2);
  let plan, signed;
  try {
    validateSweepFeeRate(feeRate);
    const netAddress = btc.Address(NET).decode(to); // reject a destination on another network
    if (!netAddress) die("invalid destination");
    plan = sweepPlan(found, feeRate, to);
    if (!plan.coins.length) die(`all UTXOs are smaller than their spending fee at ${feeRate} sat/vB`);
    if (!plan.enough) die("the spending fee leaves too little for a standard destination output");
    signed = buildSweep({keys:{height:x.h,recipient:hex.decode(x.rk),sender:x.sk?hex.decode(x.sk):null,refund:x.r,refundBlocks:REFUND_BLOCKS,net:x.net},utxos:found,secret,to,feeRate,leaf:refund?1:0});
  } catch (e) { die(e.message); }
  const tx = btc.Transaction.fromRaw(hex.decode(signed.hex), OPTS);
  if (signed.fee < Math.ceil(tx.vsize * feeRate)) die("estimated fee underfunds actual transaction size; refuse to broadcast");
  if (plan.left) console.error(`leaving ${plan.left} coin(s) too small to be worth their fee`);
  console.error(`sweeping ${plan.total} sats to ${to}, fee ${signed.fee}; txid ${signed.txid}`);
  if (signed.fee > plan.total / 10) {
    console.error(`high fee share: ${(100*signed.fee/plan.total).toFixed(2)}%; review destination, amount and fee`);
    if (!flag("--dry-run") && request.confirmTxid !== signed.txid)
      die(`fee exceeds 10%: preview first, then provide confirmTxid=${signed.txid} for this exact transaction`);
  }
  if (flag("--dry-run")) return console.log(signed.hex);

  const r = await fetch(`${esplora}/tx`, { method: "POST", body: signed.hex });
  const text = await r.text();
  if (!r.ok) die(`broadcast refused: ${text}`);
  console.log(text);
}

// 只给收信人: the 礼物钥匙 locked under the letter's password (web/lib/capsule.ts lockSecret):
//   01 <iterations / 1000: 2 bytes> <salt: 16> <iv: 12> <AES-GCM of the 32-byte key + tag>,
// the additional data its first 19 bytes, then the leaf's x-only key. PBKDF2-SHA256 of the password (NFC).
async function openGiftKey(ek, rk, password) {
  if (!password) die("this card's gift key is locked with the letter's password: pass --password <it>");
  const b = base64urlnopad.decode(ek);
  if (b.length !== 79 || b[0] !== 1) die("this card's locked gift key isn't one this script reads");
  const iterations = ((b[1] << 8) | b[2]) * 1000;
  if (iterations < 1000 || iterations > 5_000_000) die("invalid card password work factor");
  const subtle = globalThis.crypto.subtle;
  const base = await subtle.importKey("raw", new TextEncoder().encode(password.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  const key = await subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b.slice(3, 19), iterations }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const aad = new Uint8Array([...b.slice(0, 19), ...hex.decode(rk)]);
  try {
    return hex.encode(new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: b.slice(19, 31), additionalData: aad }, key, b.slice(31))));
  } catch {
    die("wrong password: it doesn't open this card's gift key");
  }
}

async function letter() {
  const reveal = x.t ?? (await (await get(`/address/${gift.address}/txs`)).json()).find((t) => t.vout?.[0]?.scriptpubkey_address === gift.address)?.txid;
  if (!reveal) die("can't find the reveal transaction (the inscription)");
  const tx = btc.Transaction.fromRaw(hex.decode((await (await get(`/tx/${reveal}/hex`)).text()).trim()), OPTS);
  const w = tx.getInput(0).finalScriptWitness;
  const ops = btc.Script.decode(w[w.length - 2]);
  const at = ops.findIndex((o, i) => (o === 0 || o === "OP_0") && ops[i + 1] === "IF");
  const isZero = (o) => o === 0 || o === "OP_0";
  const join = (parts) => {
    const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    parts.reduce((n, p) => (all.set(p, n), n + p.length), 0);
    return all;
  };
  // <key> CHECKSIG OP_0 IF "ord" (<tag> <value>)... [OP_0 <body pushes...>] ENDIF; tags are 1-byte pushes.
  const pushes = [], meta = [];
  let contentType = "";
  for (let i = at + 3; i < ops.length && ops[i] !== "ENDIF"; i += 2) {
    if (isZero(ops[i])) {
      for (i++; ops[i] instanceof Uint8Array; i++) pushes.push(ops[i]);
      break;
    }
    const tag = ops[i] instanceof Uint8Array ? ops[i][0] : ops[i];
    const value = ops[i + 1] instanceof Uint8Array ? ops[i + 1] : new Uint8Array(0);
    if (tag === 1) contentType = utf8.encode(value);
    if (tag === 5) meta.push(value);
  }
  let body;
  if (meta.length) {
    const m = cbor(join(meta));
    if (!["application/x-manent-capsule", "application/x-unimap-capsule"].includes(m?.t) || m.v !== 1 || !(m.b instanceof Uint8Array)) die("this inscription's metadata isn't a Manent letter");
    body = m.b;
  } else {
    if (!["application/x-manent-capsule", "application/x-unimap-capsule"].includes(contentType)) die("this inscription isn't a Manent letter");
    body = join(pushes); // inscribed before metadata
  }
  const nl = body.indexOf(10);
  const head = JSON.parse(utf8.encode(body.slice(0, nl)));
  const letterBytes = body.slice(nl + 1, nl + 1 + head.letter), photoBytes = head.photo ? body.slice(nl + 1 + head.letter) : null;
  let key;
  const serverHalf = opt("--server-half");
  if (serverHalf) {
    const a = base64urlnopad.decode(serverHalf), b = base64urlnopad.decode(x.b);
    key = a.map((v, i) => v ^ b[i]);
  } else {
    const tl = await import("tlock-js").then((m) => (m.default?.timelockDecrypt ? m.default : m));
    let client = tl.mainnetClient();
    if (request.beacon) {
      const info = tl.defaultChainInfo;
      if (info.hash !== "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971") die("unexpected drand chain");
      client = { options: {}, chain: () => ({ info: async () => info }),
        latest: () => Promise.reject(new Error("offline beacon only")),
        get: async round => { if (round !== request.beacon.round) throw new Error("wrong cached beacon round"); return request.beacon; } };
    }
    const originalLog = console.log;
    try { console.log = (...items) => console.error(...items); key = new Uint8Array(await tl.timelockDecrypt(head.tlock, client)); }
    finally { console.log = originalLog; } // keep plaintext output separate from library diagnostics
  }
  const aes = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  const open = async (b) => new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, aes, b.slice(12)));
  let text = await open(letterBytes), photo = photoBytes ? await open(photoBytes) : null;
  if (text[0] === 0xff) ({ text, photo } = await unlockLetter(text, photo, opt("--password")));
  console.log(new TextDecoder().decode(text));
  if (photo) {
    const outFile = request.photoOut ?? "letter.jpg";
    if (typeof outFile !== "string" || !outFile) die("photoOut must be a path");
    try { writeFileSync(outFile, photo, {flag:"wx", mode:0o600}); }
    catch (e) { if(e.code === "EEXIST") die("photo already exists; choose another photoOut path"); throw e; }
    console.error("photo saved without overwriting existing files");
  }
}

// 只给收信人: inside the letter's encryption, the text and photo are locked again under the letter's
// password (web/lib/capsule.ts lockWithPassword):
//   ff 01 <iterations / 1000: 2 bytes> <salt: 16> <iv: 12> <AES-GCM of the text + tag>,
// the additional data its first 20 bytes; the photo <iv: 12> <AES-GCM of the image> under the same key.
async function unlockLetter(inner, photo, password) {
  if (inner[1] !== 1) die("this letter's password lock is a newer kind than this script reads");
  if (!password) die("this letter is locked with a password too: pass --password <it>");
  const iterations = ((inner[2] << 8) | inner[3]) * 1000;
  if (iterations < 1000 || iterations > 5_000_000) die("this letter's password lock is damaged");
  const subtle = globalThis.crypto.subtle;
  const base = await subtle.importKey("raw", new TextEncoder().encode(password.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  const key = await subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: inner.slice(4, 20), iterations }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  try {
    const text = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: inner.slice(20, 32), additionalData: inner.slice(0, 20) }, key, inner.slice(32)));
    return { text, photo: photo ? new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: photo.slice(0, 12) }, key, photo.slice(12))) : null };
  } catch {
    die("wrong password: it doesn't open this letter");
  }
}

/** Just enough CBOR (RFC 8949) for the metadata: unsigned integers, bytes, text, arrays and maps. */
function cbor(b) {
  let at = 0;
  const item = () => {
    const first = b[at++], major = first >> 5, info = first & 31;
    let n = info;
    if (info >= 24) {
      if (info > 26) die("metadata: CBOR this script doesn't read");
      n = 0;
      for (let i = 0; i < 1 << (info - 24); i++) n = n * 256 + b[at++];
    }
    if (major === 0) return n;
    if (major === 2) return b.slice(at, (at += n));
    if (major === 3) return utf8.encode(b.slice(at, (at += n)));
    if (major === 4) return Array.from({ length: n }, item);
    if (major === 5) return Object.fromEntries(Array.from({ length: n }, () => [item(), item()]));
    die("metadata: CBOR this script doesn't read");
  };
  return item();
}
