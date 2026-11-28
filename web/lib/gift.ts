// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// 礼物: bitcoin sent with a 时间胶囊, locked by Bitcoin itself until block H (api/gift.py has the
// whole design). Everything here runs in the browser and holds no state: the gift's Taproot address
// and its spending paths, the ord inscription (commit and reveal) that carries the encrypted letter
// in its metadata into the gift's own UTXO, showing an envelope, the sweep a recipient signs after H, the 2-of-2 split of the letter's
// key, and the 时间锁 card's packed text. On the gift network the server's rules name: a test network,
// or mainnet where the server opted in (api/gift.py GIFT_MAINNET). Addresses are made for that network
// (btcNet) and read on whichever network they are written for.
//
// The gift address: internal key = BIP-341's NUMS point (no key path), leaves
//   1. <H> OP_CHECKLOCKTIMEVERIFY OP_DROP <recipient> OP_CHECKSIG
//   2. <H + 52560> OP_CHECKLOCKTIMEVERIFY OP_DROP <sender> OP_CHECKSIG   (the refund; optional)
// Must match taproot_address in api/gift.py; lib/gift.test.ts and tests/test_gift.py share vectors.

import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64urlnopad, hex, utf8 } from "@scure/base";
import { HDKey } from "@scure/bip32";
import * as btc from "@scure/btc-signer";

import { LOCK_LETTER_BYTES, LOCK_PHOTO_BYTES, lockSecret, SECRET_LOCK_BYTES, unlockSecret, WrongPassword } from "./capsule.ts";
import { decodeCode, encodeCode, rowsFor } from "./giftcode.ts";

export const GIFT_TIERS = [50_000, 100_000, 200_000, 300_000, 500_000] as const;
export const GIFT_MIN = 50_000;
export const REFUND_BLOCKS = 52_560; // about a year of blocks after H
/** Every refund span a gift has been sealed with, newest first: 262_800 (about five years) until
 * 2026-10-27. A card doesn't say which, so its address is looked for under each (timelockSpans). */
export const REFUND_SPANS = [REFUND_BLOCKS, 262_800, 10] as const;
/** The spans a gift on net may have been sealed with: never the test networks' 10 on mainnet, so a
 * hand-built mainnet card can't promise its sender a take-back 10 blocks after H (audit 2026-11-07 L3). */
export const refundSpansFor = (net: string | null | undefined): readonly number[] => (net === "mainnet" ? REFUND_SPANS.filter((n) => n >= REFUND_BLOCKS) : REFUND_SPANS);
/** On a test network only, a gift sealed from 2026-11-06 can be taken back 10 blocks after H, so taking
 * back is tried with real transactions before mainnet; mainnet's is always REFUND_BLOCKS. */
export const TEST_REFUND_BLOCKS = 10;
export const refundBlocksFor = (net: string | null | undefined) => (net === "mainnet" ? REFUND_BLOCKS : TEST_REFUND_BLOCKS);
export const NETWORKS = ["signet", "testnet", "testnet4", "mainnet"] as const;
export type GiftNetwork = (typeof NETWORKS)[number];
export const NETWORK_NAMES: Record<GiftNetwork, string> = { signet: "Signet", testnet: "Testnet3", testnet4: "Testnet4", mainnet: "Mainnet" };
/** Real bitcoin: no 测试网 / 测试币 labels, mainnet addresses. Only when the server's rules say so. */
export const isMainnet = (n: string | null | undefined) => n === "mainnet";
/** A capsule's content type: a JSON header line, then the ciphertexts' bytes. It names the body in
 * the inscription's metadata (letterMetadata); letters inscribed before that had it as their content.
 * Manent's own name since 2026-11-09 (Kevin: before launch, while it costs least); the letters sealed
 * before carry unimap's (LEGACY_CONTENT_TYPE) for good, so both are read, always. Same length, so the
 * size and the fee of a letter are the same under either. */
export const CONTENT_TYPE = "application/x-manent-capsule";
export const LEGACY_CONTENT_TYPE = "application/x-unimap-capsule";
export const CAPSULE_TYPES: readonly string[] = [CONTENT_TYPE, LEGACY_CONTENT_TYPE];
/** The header's p, likewise: manent's written, unimap's still read. */
const PROTOCOLS: readonly string[] = ["manent-capsule", "unimap-capsule"];
const TEST = btc.TEST_NETWORK; // signet, testnet3 and testnet4 all use tb / m,n / 2
/** The address encoding of a gift network: mainnet's bc / 1 / 3, else the test networks' tb / m,n / 2.
 * Undefined (a caller that doesn't say) is a test network, as before mainnet. */
export const btcNet = (n?: string | null): typeof btc.NETWORK => (n === "mainnet" ? btc.NETWORK : TEST);
const OPTS = { allowUnknownOutputs: true, allowUnknownInputs: true, disableScriptCheck: true };
const MAX_PUSH = 520;

export const isGiftNetwork = (n: unknown): n is GiftNetwork => typeof n === "string" && (NETWORKS as readonly string[]).includes(n);
/** A test-network address of a kind this page can pay (tb1…, or a testnet base58 one). */
export const isTestAddress = (a: string) => /^(tb1[02-9ac-hj-np-z]{8,87}|[mn2][1-9A-HJ-NP-Za-km-z]{25,34})$/.test(a.trim());
/** A mainnet address of a kind this page can pay (bc1…, or a base58 1… / 3… one). */
export const isMainAddress = (a: string) => /^(bc1[02-9ac-hj-np-z]{8,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/.test(a.trim());
/** An address on the gift network n: mainnet's on mainnet, a test network's on the others. */
export const isNetAddress = (a: string, n?: string | null) => (isMainnet(n) ? isMainAddress(a) : isTestAddress(a));

const REGTEST = { ...TEST, bech32: "bcrt" };
/** The network an address is written for, from its prefix (bc1 / 1 / 3, bcrt1, else a test network's). */
function netOfAddress(address: string): typeof btc.NETWORK {
  const a = address.trim().toLowerCase();
  return a.startsWith("bcrt1") ? REGTEST : a.startsWith("bc1") || /^[13]/.test(a) ? btc.NETWORK : TEST;
}
/** An address decoded on the network it is written for; throws when it can't be read. */
const decodeAddress = (address: string) => btc.Address(netOfAddress(address)).decode(address.trim());
/** An address's scriptPubKey, on the network it is written for; throws when it can't be read. */
const outScript = (address: string) => btc.OutScript.encode(decodeAddress(address));
/** An address's scriptPubKey on whichever network it is written for (mainnet, a test network, regtest), or null. */
function scriptOf(address: string): Uint8Array | null {
  for (const net of [btc.NETWORK, TEST, REGTEST]) {
    try {
      return btc.OutScript.encode(btc.Address(net).decode(address.trim()));
    } catch {}
  }
  return null;
}
/** Whether two addresses are one script: the same key's address on mainnet and on a test network
 * is (bc1p… and tb1p…). An inscribed letter needs no signature when the wallet pays its commit from
 * the address it signed in with: the commit's inputs show who sent it (api/gift.py _check_inputs). */
export function sameScript(a: string, b: string): boolean {
  const x = scriptOf(a), y = scriptOf(b);
  return !!x && !!y && hex.encode(x) === hex.encode(y);
}

// ---- keys --------------------------------------------------------------------------------

/** The NUMS point of BIP-341: nobody knows a private key for it, so the gift has no key path. */
export const NUMS = btc.taprootNumsKey();

/** A fresh secret key (for the 礼物钥匙 and the reveal's one-time key). */
export const newSecret = (): Uint8Array => schnorr.utils.randomSecretKey();
export const xonlyOf = (secret: Uint8Array): Uint8Array => schnorr.getPublicKey(secret);

/** An x-only key from 64 hex, or a 66-hex compressed key (its prefix dropped); null if not a curve point. */
export function parseXonly(input: string | null | undefined): Uint8Array | null {
  let s = (input ?? "").trim().toLowerCase();
  if (s.length === 66 && (s.startsWith("02") || s.startsWith("03"))) s = s.slice(2);
  if (!/^[0-9a-f]{64}$/.test(s)) return null;
  try {
    secp256k1.Point.fromHex("02" + s);
    return hex.decode(s);
  } catch {
    return null;
  }
}

/** Split a 32-byte key into two halves that only open it together (xor): one for unimap, one for the 时间锁. */
export function splitKey(key: Uint8Array, server = crypto.getRandomValues(new Uint8Array(32))): { server: Uint8Array; recipient: Uint8Array } {
  if (key.length !== 32 || server.length !== 32) throw new Error("a 32-byte key");
  return { server, recipient: key.map((b, i) => b ^ server[i]) };
}
export const joinKey = (a: Uint8Array, b: Uint8Array): Uint8Array => a.map((x, i) => x ^ b[i]);
export const b64url = { encode: (b: Uint8Array) => base64urlnopad.encode(b), decode: (s: string) => base64urlnopad.decode(s) };

// ---- the gift address --------------------------------------------------------------------

export type GiftKeys = { height: number; recipient: Uint8Array; sender: Uint8Array | null; refund: boolean; refundBlocks?: number; net?: GiftNetwork }; // refundBlocks: REFUND_BLOCKS unless sealed with an older span; net: the address's network (a test network unless given)

/** <height> OP_CHECKLOCKTIMEVERIFY OP_DROP <xonly> OP_CHECKSIG */
export const lockLeaf = (height: number, xonly: Uint8Array): Uint8Array => btc.Script.encode([height, "CHECKLOCKTIMEVERIFY", "DROP", xonly, "CHECKSIG"]);

/** The gift's leaf scripts: the recipient's, then the refund's when it is on. */
export function giftLeaves(g: GiftKeys): Uint8Array[] {
  if (g.refund && !g.sender) throw new Error("the refund leaf needs the sender's key");
  return g.refund ? [lockLeaf(g.height, g.recipient), lockLeaf(g.height + (g.refundBlocks ?? REFUND_BLOCKS), g.sender!)] : [lockLeaf(g.height, g.recipient)];
}

/** The gift's Taproot output: its address, scriptPubKey, and the leaves with their control blocks. */
export function giftTaproot(g: GiftKeys) {
  const leaves = giftLeaves(g);
  const tree = leaves.length === 1 ? { script: leaves[0] } : leaves.map((script) => ({ script }));
  return btc.p2tr(NUMS, tree, btcNet(g.net), true);
}

/** Why an amount can't be a gift, or null: whole sats, at least 50,000, at most max. */
export function amountProblem(sats: number, max: number): "min" | "max" | "whole" | null {
  if (!Number.isInteger(sats)) return "whole";
  if (sats < GIFT_MIN) return "min";
  return sats > max ? "max" : null;
}

/** The line a gift adds to the capsule's signed text. Must match gift_line in api/gift.py. */
export const giftLine = (g: { sats: number; address: string; height: number; network: string }) =>
  `gift: ${g.sats} sats to ${g.address} unlocking at block ${g.height} on ${g.network}`;

/** The line an inscribed letter without a gift (上链的信) adds to the signed text. Must match letter_line in api/gift.py. */
export const letterLine = (l: { network: string; drand_round: number }) => `inscribed: on ${l.network}, key timelocked to drand round ${l.drand_round}`;

/** What the reveal of a letter without a gift sends on: the inscribed sat's output (api/gift.py POSTAGE). */
export const POSTAGE = 546;

// ---- the inscription ---------------------------------------------------------------------

/** What is inscribed: who it's for in no way at all; only the network, H, the drand round and the
 * timelock-encrypted key in a JSON line, then the letter's and photo's ciphertexts (iv || AES-GCM). */
export type GiftContent = { net: GiftNetwork; h: number; round: number; tlock: string; fingerprint: string; letter: Uint8Array; photo: Uint8Array | null };
type Header = { p: string; v: 1; net: GiftNetwork; h: number; round: number; tlock: string; fingerprint: string; letter: number; photo: number };

export function encodeContent(c: GiftContent): Uint8Array {
  const head: Header = { p: PROTOCOLS[0], v: 1, net: c.net, h: c.h, round: c.round, tlock: c.tlock, fingerprint: c.fingerprint, letter: c.letter.length, photo: c.photo?.length ?? 0 };
  const line = utf8.decode(JSON.stringify(head) + "\n");
  const all = new Uint8Array(line.length + c.letter.length + (c.photo?.length ?? 0));
  all.set(line);
  all.set(c.letter, line.length);
  if (c.photo) all.set(c.photo, line.length + c.letter.length);
  return all;
}

export function decodeContent(body: Uint8Array): GiftContent | null {
  const nl = body.indexOf(10);
  if (nl < 0) return null;
  try {
    const h = JSON.parse(utf8.encode(body.slice(0, nl))) as Header;
    if (!PROTOCOLS.includes(h.p) || h.v !== 1 || !isGiftNetwork(h.net) || body.length !== nl + 1 + h.letter + h.photo) return null;
    const letter = body.slice(nl + 1, nl + 1 + h.letter);
    return { net: h.net, h: h.h, round: h.round, tlock: h.tlock, fingerprint: h.fingerprint, letter, photo: h.photo ? body.slice(nl + 1 + h.letter) : null };
  } catch {
    return null;
  }
}

// ---- the envelope a wallet shows ---------------------------------------------------------
// The capsule's bytes aren't the inscription's content, which wallets and ordinals.com would show
// as an unknown file: they ride in its metadata (ord tag 5, CBOR, in 520-byte pushes), and what is
// shown is an envelope. Either the shared envelope image the operator inscribed once per network
// (CAPSULE_ENVELOPE_INSCRIPTION, web/scripts/inscribe-envelope.mjs), by ord's delegate tag (11), with
// no content of the letter's own; or, with none set, a small SVG of a sealed envelope as the
// inscription's own content, naming only the block it opens at (envelopeSvg). Must match api/gift.py.
//
// The envelope, byte for byte (each tag a 1-byte push, never an OP_n):
//   <key> OP_CHECKSIG OP_0 OP_IF "ord"
//     [01 "image/svg+xml"]                    the fallback only
//     05 <metadata chunk> 05 <chunk> ...      cborEncode({ t: CONTENT_TYPE, v: 1, b: <encodeContent body> })
//     [0b <delegate id>]                      the shared envelope only: txid reversed, index LE trimmed
//     [OP_0 <svg in 520-byte pushes>]         the fallback only
//   OP_ENDIF
// Letters inscribed before this (no metadata: content type CONTENT_TYPE, the body as content) are
// still read (capsuleContent), and a draft saved without a face is still built that way (lib/giftseal.ts).

/** What an inscribed letter shows: the shared envelope inscription (by delegate), or its own SVG
 * saying the block it opens at. */
export type Face = { delegate: string } | { opens: number };
export const SVG_TYPE = "image/svg+xml";
export const INSCRIPTION_ID = /^[0-9a-f]{64}i\d+$/;

/** The fallback envelope: a sealed envelope and "Opens at block N", nothing else (no names, no
 * letter). About 700 bytes. Must match envelope_svg in api/gift.py byte for byte. */
export const envelopeSvg = (height: number): Uint8Array =>
  utf8.decode(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 200">' +
      '<rect width="300" height="200" rx="6" fill="#f3eee4"/>' +
      '<path d="M0 0L150 112L300 0M0 200L120 90M300 200L180 90" fill="none" stroke="#d8d0c2" stroke-width="1.5"/>' +
      '<g transform="rotate(-6 150 100)"><circle cx="150" cy="100" r="28" fill="#b8352a"/>' +
      '<circle cx="150" cy="100" r="22" fill="none" stroke="#f3eee4" stroke-width="1.2" opacity=".85"/>' +
      '<text x="150" y="107" text-anchor="middle" font-family="serif" font-weight="700" font-size="19" fill="#f3eee4">封</text></g>' +
      `<text x="150" y="182" text-anchor="middle" font-family="monospace" font-size="11" fill="#6b655c">Opens at block ${height}</text></svg>`,
  );

/** An inscription id as ord's delegate (and parent) tag holds it: the txid's 32 bytes in internal
 * order (reversed from how it is written), then the index little-endian with trailing zeros dropped. */
export function delegateBytes(id: string): Uint8Array {
  if (!INSCRIPTION_ID.test(id)) throw new Error("not an inscription id");
  const [txid, index] = id.split("i");
  let n = Number(index);
  if (!Number.isSafeInteger(n) || n > 0xffffffff) throw new Error("not an inscription id");
  const idx: number[] = [];
  for (let i = 0; i < 4; i++, n = Math.floor(n / 256)) idx.push(n % 256);
  while (idx.length && idx[idx.length - 1] === 0) idx.pop();
  return new Uint8Array([...hex.decode(txid).reverse(), ...idx]);
}

/** delegateBytes undone; null if the bytes can't be an id. */
export function delegateId(b: Uint8Array): string | null {
  if (b.length < 32 || b.length > 36) return null;
  let n = 0;
  for (let i = b.length - 1; i >= 32; i--) n = n * 256 + b[i];
  return `${hex.encode(b.slice(0, 32).reverse())}i${n}`;
}

// ---- CBOR, just what the metadata needs (RFC 8949: unsigned integers, bytes, text, arrays, maps) ----

export type Cbor = number | string | Uint8Array | Cbor[] | { [key: string]: Cbor };

function cborHead(major: number, n: number): number[] {
  const m = major << 5;
  if (n < 24) return [m | n];
  if (n < 0x100) return [m | 24, n];
  if (n < 0x10000) return [m | 25, n >> 8, n & 0xff];
  if (n <= 0xffffffff) return [m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  throw new Error("too large for this CBOR");
}

export function cborEncode(v: Cbor): Uint8Array {
  const parts: Uint8Array[] = [];
  const put = (x: Cbor) => {
    if (typeof x === "number") {
      if (!Number.isSafeInteger(x) || x < 0) throw new Error("only unsigned integers");
      parts.push(new Uint8Array(cborHead(0, x)));
    } else if (typeof x === "string" || x instanceof Uint8Array) {
      const b = typeof x === "string" ? utf8.decode(x) : x;
      parts.push(new Uint8Array(cborHead(typeof x === "string" ? 3 : 2, b.length)), b);
    } else if (Array.isArray(x)) {
      parts.push(new Uint8Array(cborHead(4, x.length)));
      x.forEach(put);
    } else {
      const keys = Object.keys(x);
      parts.push(new Uint8Array(cborHead(5, keys.length)));
      for (const k of keys) (put(k), put(x[k]));
    }
  };
  put(v);
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => (all.set(p, at), at + p.length), 0);
  return all;
}

/** The one CBOR item that is the whole of b, of the kinds cborEncode writes (map keys text); throws otherwise. */
export function cborDecode(b: Uint8Array): Cbor {
  let at = 0;
  const need = (n: number) => {
    if (at + n > b.length) throw new Error("CBOR cut short");
  };
  const item = (depth: number): Cbor => {
    if (depth > 16) throw new Error("CBOR too deep");
    need(1);
    const first = b[at++], major = first >> 5, info = first & 31;
    let n = info;
    if (info >= 24) {
      if (info > 26) throw new Error("CBOR this reader doesn't take");
      const len = 1 << (info - 24);
      need(len);
      n = 0;
      for (let i = 0; i < len; i++) n = n * 256 + b[at++];
    }
    if (major === 0) return n;
    if (major === 2 || major === 3) {
      need(n);
      const s = b.slice(at, (at += n));
      return major === 2 ? s : new TextDecoder("utf-8", { fatal: true }).decode(s);
    }
    if (major === 4) return Array.from({ length: n }, () => item(depth + 1));
    if (major === 5) {
      const m: { [key: string]: Cbor } = {};
      for (let i = 0; i < n; i++) {
        const k = item(depth + 1);
        if (typeof k !== "string") throw new Error("CBOR map keys are text here");
        m[k] = item(depth + 1);
      }
      return m;
    }
    throw new Error("CBOR this reader doesn't take");
  };
  const v = item(0);
  if (at !== b.length) throw new Error("CBOR has bytes after it");
  return v;
}

/** The letter's metadata: the capsule's body (encodeContent) under its content type. */
export const letterMetadata = (body: Uint8Array, type: string = CONTENT_TYPE): Uint8Array => cborEncode({ t: type, v: 1, b: body });

const chunked = (b: Uint8Array): Uint8Array[] => {
  const out: Uint8Array[] = [];
  for (let i = 0; i < b.length; i += MAX_PUSH) out.push(b.slice(i, i + MAX_PUSH));
  return out;
};
const tag = (n: number) => new Uint8Array([n]); // a 1-byte push, as ord writes a tag

/** The ord envelope: <key> OP_CHECKSIG OP_FALSE OP_IF "ord" 01 <content type> OP_0 <body in 520-byte pushes> OP_ENDIF.
 * A letter inscribed before metadata is this, with CONTENT_TYPE and the capsule's body. */
export function inscriptionScript(xonly: Uint8Array, contentType: string, body: Uint8Array): Uint8Array {
  return btc.Script.encode([xonly, "CHECKSIG", "OP_0", "IF", utf8.decode("ord"), tag(1), utf8.decode(contentType), "OP_0", ...chunked(body), "ENDIF"]);
}

/** A letter's envelope: the capsule's body in the metadata, and the face it shows (see above). */
export function letterScript(xonly: Uint8Array, body: Uint8Array, face: Face, type: string = CONTENT_TYPE): Uint8Array {
  const meta = chunked(letterMetadata(body, type)).flatMap((c) => [tag(5), c]);
  const fields =
    "delegate" in face
      ? [...meta, tag(11), delegateBytes(face.delegate)]
      : [tag(1), utf8.decode(SVG_TYPE), ...meta, "OP_0" as const, ...chunked(envelopeSvg(face.opens))];
  return btc.Script.encode([xonly, "CHECKSIG", "OP_0", "IF", utf8.decode("ord"), ...fields, "ENDIF"]);
}

export type Inscription = { contentType: string; body: Uint8Array; metadata: Uint8Array | null; delegate: string | null };

/** The first ord envelope in a tapscript: its content type, body, metadata (tag 5's pushes joined)
 * and delegate; null if there is none. */
export function parseInscription(script: Uint8Array): Inscription | null {
  let ops: (string | number | Uint8Array)[];
  try {
    ops = btc.Script.decode(script) as (string | number | Uint8Array)[];
  } catch {
    return null;
  }
  const isZero = (op: unknown) => op === 0 || op === "OP_0";
  const eq = (x: unknown, s: string) => x instanceof Uint8Array && utf8.encode(x) === s;
  const tagOf = (op: unknown) => (op instanceof Uint8Array && op.length === 1 ? op[0] : typeof op === "number" && op >= 1 && op <= 16 ? op : null);
  const join = (parts: Uint8Array[]) => {
    const all = new Uint8Array(parts.reduce((n, b) => n + b.length, 0));
    parts.reduce((at, b) => (all.set(b, at), at + b.length), 0);
    return all;
  };
  for (let i = 0; i + 2 < ops.length; i++) {
    if (!isZero(ops[i]) || ops[i + 1] !== "IF" || !eq(ops[i + 2], "ord")) continue;
    let contentType = "", delegate: string | null = null;
    const body: Uint8Array[] = [], meta: Uint8Array[] = [];
    for (let j = i + 3; j < ops.length && ops[j] !== "ENDIF"; j += 2) {
      if (isZero(ops[j])) {
        for (j++; j < ops.length && ops[j] instanceof Uint8Array; j++) body.push(ops[j] as Uint8Array);
        break;
      }
      const v = ops[j + 1], value = v instanceof Uint8Array ? v : isZero(v) ? new Uint8Array(0) : null;
      if (value == null) break;
      const k = tagOf(ops[j]);
      if (k === 1) contentType = utf8.encode(value);
      else if (k === 5) meta.push(value);
      else if (k === 11) delegate = delegateId(value);
    }
    return { contentType, body: join(body), metadata: meta.length ? join(meta) : null, delegate };
  }
  return null;
}

/** The capsule a letter's inscription carries: from its metadata, or (a letter inscribed before
 * metadata) from its content; null if it carries none. */
export function capsuleContent(ins: Inscription | null): GiftContent | null {
  if (!ins) return null;
  if (ins.metadata) {
    try {
      const m = cborDecode(ins.metadata) as Record<string, Cbor>;
      if (m && typeof m === "object" && typeof m.t === "string" && CAPSULE_TYPES.includes(m.t) && m.v === 1 && m.b instanceof Uint8Array) return decodeContent(m.b);
    } catch {}
    return null;
  }
  return CAPSULE_TYPES.includes(ins.contentType) ? decodeContent(ins.body) : null;
}

/** As api/gift.py check_inscription: why a reveal's inscription isn't this capsule's letter, or null.
 * The letter's and photo's bytes must hash to the fingerprint the sender signed and its block be
 * the capsule's; it must show one of envelopes (the shared envelope's ids, by delegate) or the
 * fallback SVG for that block. A letter inscribed before metadata is taken with no envelope. */
export function inscriptionProblem(ins: Inscription | null, o: { fingerprint: string; height: number; envelopes: string[] }): string | null {
  const c = capsuleContent(ins);
  if (!ins || !c) return "the reveal doesn't carry this capsule's letter";
  const both = c.photo ? new Uint8Array([...c.letter, ...c.photo]) : c.letter;
  if (hex.encode(sha256(both)) !== o.fingerprint || c.h !== o.height) return "the reveal doesn't carry this capsule's letter";
  if (!ins.metadata) return null;
  const ok = ins.delegate != null ? o.envelopes.includes(ins.delegate) : ins.contentType === SVG_TYPE && hex.encode(ins.body) === hex.encode(envelopeSvg(o.height));
  return ok ? null : "the reveal's envelope isn't this server's";
}

/** The commit address: the reveal's one-time key, with the envelope as its one leaf. */
export function commitTaproot(revealSecret: Uint8Array, envelope: Uint8Array, net?: GiftNetwork) {
  return btc.p2tr(xonlyOf(revealSecret), { script: envelope }, btcNet(net), true);
}

export type Outpoint = { txid: string; vout: number; value: number };

/** Sign a script-path input with secret and write its witness (sig, script, control block) by hand,
 * since these leaves aren't kinds the library finalizes itself. */
function signLeaf(tx: btc.Transaction, idx: number, secret: Uint8Array) {
  tx.signIdx(secret, idx);
  const input = tx.getInput(idx);
  const [cb, scriptVer] = input.tapLeafScript![0];
  const sig = input.tapScriptSig![0][1];
  tx.updateInput(idx, { finalScriptWitness: [sig, scriptVer.slice(0, -1), btc.TaprootControlBlock.encode(cb)] }, true);
}

/** The reveal signals replaceability (BIP-125): a reveal that sits unmined can be signed again at a
 * higher fee (bumpReveal), which a gift needs, since its output is locked by CLTV and no one can
 * CPFP it before H (audit 2026-11-01 H1). */
export const REVEAL_SEQUENCE = 0xfffffffd;
/** How much more than the rate at hand the commit funds the reveal with, so a bump has room: the
 * difference comes back to the sender as the reveal's change (revealBudget). */
export const BUMP_FACTOR = 2;

/** The reveal: spends the commit through the envelope leaf and pays giftSats to the gift address
 * as output 0, so the inscribed sat lands in the gift. Signed here with the one-time key. With
 * `change` and `fee`, what is left of the commit above giftSats and fee goes back to `change` as
 * output 1 when it is above that script's dust line (else it goes to the miners); without them, as
 * before, everything above giftSats is the fee. */
export function buildReveal(o: { secret: Uint8Array; envelope: Uint8Array; commit: Outpoint; giftAddress: string; giftSats: number; change?: string | null; fee?: number }) {
  const c = commitTaproot(o.secret, o.envelope);
  const make = (changeValue: number | null) => {
    const tx = new btc.Transaction(OPTS);
    tx.addInput({ txid: o.commit.txid, index: o.commit.vout, sequence: REVEAL_SEQUENCE, witnessUtxo: { script: c.script, amount: BigInt(o.commit.value) }, tapLeafScript: c.tapLeafScript });
    // No tapInternalKey: with it the library would sign the key path (the same key) and the envelope would never be revealed.
    tx.addOutput({ script: outScript(o.giftAddress), amount: BigInt(o.giftSats) });
    if (changeValue != null) tx.addOutput({ script: outScript(o.change!), amount: BigInt(changeValue) });
    signLeaf(tx, 0, o.secret);
    return tx;
  };
  if (!o.change || o.fee == null) {
    const tx = make(null);
    return { hex: tx.hex, txid: tx.id, vsize: tx.vsize, fee: o.commit.value - o.giftSats, change: 0 };
  }
  const left = o.commit.value - o.giftSats - o.fee;
  if (left < 0) throw new Error(`the commit holds too little for this fee: ${o.commit.value} < ${o.giftSats + o.fee}`);
  const tx = left >= dustOf(o.change) ? make(left) : make(null);
  return { hex: tx.hex, txid: tx.id, vsize: tx.vsize, fee: o.commit.value - o.giftSats - (left >= dustOf(o.change) ? left : 0), change: left >= dustOf(o.change) ? left : 0 };
}

/** The most a fee rate from an explorer is taken for, sats/vB (audit 2026-10-27 A2): an explorer that
 * is wrong, hijacked or pointed at by a bad server mustn't be able to turn the wallet's coins into a
 * miner's fee. The wallet pays for one commit and one reveal, not for a congested block. */
export const MAX_FEE_RATE = 50;
/** An explorer's fee estimate clamped to [1, MAX_FEE_RATE] sats/vB (NaN or nothing: 1). */
export const clampFeeRate = (rate: unknown) => Math.min(MAX_FEE_RATE, Math.max(1, Math.ceil(Number(rate) || 1)));

/** The fee rate a commit and its reveal are paid at, from an explorer's answers: mempool's
 * /v1/fees/recommended halfHourFee when it gives it (what mempool.space itself shows; steady when the
 * chain is empty), else Esplora's /fee-estimates for a block or so (bitcoind's estimatesmartfee, which
 * on an empty chain wandered 1–3 sat/vB between the page and the signature: 2026-11-10, a letter
 * quoted 3,936 sats paid 1,292), floored at the lowest rate mempool says still gets mined (economyFee,
 * minimumFee), then clamped. No usable estimate throws: a reveal paid a guessed rate could sit unmined
 * with the gift's sats in it, so nothing is funded on a guess (audit 2026-11-01). */
export function pickFeeRate(estimates: Record<string, unknown> | null | undefined, recommended?: Record<string, unknown> | null): number {
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null);
  const est = num(recommended?.halfHourFee) ?? num(estimates?.["2"]) ?? num(estimates?.["3"]) ?? num(estimates?.["6"]);
  if (est == null) throw new Error("no fee estimate from the explorer");
  const floor = Math.max(num(recommended?.economyFee) ?? 0, num(recommended?.minimumFee) ?? 0);
  return clampFeeRate(Math.max(est, floor)); // never more than MAX_FEE_RATE sats/vB
}

/** Esplora's API for each gift network, as api/gift.py has it (mainnet: only where the server opted in). */
export const ESPLORA: Record<GiftNetwork, string> = {
  signet: "https://mempool.space/signet/api",
  testnet: "https://mempool.space/testnet/api",
  testnet4: "https://mempool.space/testnet4/api",
  mainnet: "https://mempool.space/api",
};

/** A second, independent explorer for the tip check alone (giftseal.ts checkTip): when mempool.space
 * answers a tip that lags the server's, this one is asked before sealing is refused. A mempool.space
 * node can stop following the chain; Kevin's iPhone 13 read 975,251 from it for 12 blocks (2026-11-10). */
export const TIP_BACKUP: Partial<Record<GiftNetwork, string>> = {
  signet: "https://blockstream.info/signet/api",
  testnet: "https://blockstream.info/testnet/api",
  mainnet: "https://blockstream.info/api",
};

/** The explorer a client will ask: the one the rules name when it is https on a trusted host
 * (mempool.space, or Satsworld's own: hosts), else the network's default. A server, or someone between,
 * mustn't be able to point the wallet's coin selection, fee rate, tip and broadcasts at just anything
 * (audit 2026-10-27 A2; mobile/src/chain.ts has the same). */
export function trustedEsplora(base: string | null | undefined, network: GiftNetwork, hosts: Iterable<string> = []): string {
  const ok = new Set(["mempool.space", ...hosts]);
  try {
    const u = base && base !== "demo" ? new URL(base) : null;
    // On mempool.space, only the gift network's own API: another network's would show another chain.
    if (u && u.protocol === "https:" && ok.has(u.host) && !u.username && !u.password && (u.host !== "mempool.space" || base!.replace(/\/+$/, "") === ESPLORA[network])) return base!.replace(/\/+$/, "");
  } catch {}
  return ESPLORA[network];
}

/** The reveal's fee at feeRate sats/vB: its size doesn't depend on the commit's txid, so a dummy one
 * measures it; with `change`, the size with a change output to that address. */
export function revealFee(secret: Uint8Array, envelope: Uint8Array, giftAddress: string, giftSats: number, feeRate: number, change?: string | null): number {
  const commit = { txid: "00".repeat(32), vout: 0, value: giftSats + 10_000_000 };
  const { vsize } = change ? buildReveal({ secret, envelope, giftAddress, giftSats, commit, change, fee: 1_000_000 }) : buildReveal({ secret, envelope, giftAddress, giftSats, commit });
  return Math.ceil(vsize * feeRate);
}

/** The rate a bump may go up to from a given one: BUMP_FACTOR times it, never more than MAX_FEE_RATE. */
export const bumpRate = (feeRate: number) => clampFeeRate(Math.max(feeRate * BUMP_FACTOR, feeRate + 2));

/** What the commit sends the reveal: the reveal's fee at bumpRate(feeRate), so a reveal paid at
 * feeRate leaves room to be signed again at up to that rate (bumpReveal); the difference comes back
 * to `change` with the reveal. Without a change address (the demo), the fee at feeRate as before. */
export function revealBudget(secret: Uint8Array, envelope: Uint8Array, giftAddress: string, giftSats: number, feeRate: number, change?: string | null): number {
  return change ? revealFee(secret, envelope, giftAddress, giftSats, bumpRate(feeRate), change) : revealFee(secret, envelope, giftAddress, giftSats, feeRate);
}

/** The smallest fee a replacement of a reveal that paid `fee` must carry (BIP-125 rule 4: the old
 * fee plus one sat a vbyte of the new one), plus a little, so a node takes it. */
export const bumpFloor = (fee: number, vsize: number) => fee + vsize + 1;

/** A reveal signed again at a higher fee, to replace one that sits unmined: the same commit, the same
 * inscription, output 0 unchanged (the gift's amount), less change (or none). The fee is the larger of
 * feeRate's and the floor a replacement needs (bumpFloor), and never more than the commit holds above
 * the gift; null when the commit has no more room than the last reveal paid (the budget is spent). */
export function bumpReveal(o: { secret: Uint8Array; envelope: Uint8Array; commit: Outpoint; giftAddress: string; giftSats: number; change: string | null | undefined; lastFee: number; feeRate: number }) {
  const room = o.commit.value - o.giftSats;
  const vsize = revealFee(o.secret, o.envelope, o.giftAddress, o.giftSats, 1, o.change);
  const want = Math.max(Math.ceil(vsize * o.feeRate), bumpFloor(o.lastFee, vsize));
  const fee = Math.min(want, room);
  if (fee <= o.lastFee) return null;
  return buildReveal({ ...o, fee });
}

// ---- what an inscription costs -----------------------------------------------------------
// Before anything is signed, the write page shows the network fee: vbytes × fee rate. The envelope
// sits in the reveal's witness, which weighs a quarter, so the reveal is about metadata bytes / 4
// plus its fixed parts and its face (the delegate's id, or the fallback SVG); the commit is an
// ordinary payment, one output longer for a paid letter (its service fee). Both are worked out byte
// for byte here, as buildReveal and commitPsbt build them (lib/gift.test.ts checks against
// buildReveal with letterScript, and against a signed commitPsbt).

/** The inscription's JSON header line (encodeContent), its timelock included: 801–805 bytes on mainnet
 * (2026-11-09), so 840 to stay above it: the fee shown is the most that is paid. */
export const HEADER_BYTES = 840;
/** The commit: one wallet input (P2WPKH, the larger kind), the commit output and change. */
export const COMMIT_VBYTES = 11 + 43 * 2 + 68;
/** An output's vbytes: 8 (amount) + 1 + its scriptPubKey; P2TR 43, P2WPKH 31. A paid letter's commit
 * has one more, the service fee's (api/gift.py chain_fee: a tb1p or tb1q address). */
export const P2TR_OUTPUT_VBYTES = 43;
export const P2WPKH_OUTPUT_VBYTES = 31;
export function outputVbytes(address: string): number {
  try {
    return decodeAddress(address).type === "wpkh" ? P2WPKH_OUTPUT_VBYTES : P2TR_OUTPUT_VBYTES;
  } catch {
    return P2TR_OUTPUT_VBYTES; // unknown yet (the wallet's own, in the demo): the larger
  }
}
/** The commit's vbytes with the service fee's output (feeOutput: its vbytes; 0 for a 首封). */
export const commitVbytes = (feeOutput = 0) => COMMIT_VBYTES + feeOutput;

const pushLen = (n: number) => (n <= 75 ? 1 : n <= 255 ? 2 : 3) + n;
const varintLen = (n: number) => (n < 0xfd ? 1 : n <= 0xffff ? 3 : 5);
const cborHeadLen = (n: number) => (n < 24 ? 1 : n < 0x100 ? 2 : n < 0x10000 ? 3 : 5);
/** n bytes in 520-byte pushes, each after a 1-byte tag push when tagged (2 bytes more a push). */
function pushesLength(n: number, tagged: boolean): number {
  let all = 0;
  for (let i = 0; i < n; i += MAX_PUSH) all += (tagged ? 2 : 0) + pushLen(Math.min(MAX_PUSH, n - i));
  return all;
}

/** letterMetadata's length for a body of n bytes: a map of three, "t" (the content type), "v" (1), "b" (the body). */
export const metadataLength = (n: number) => 1 + 2 + cborHeadLen(CONTENT_TYPE.length) + CONTENT_TYPE.length + 2 + 1 + 2 + cborHeadLen(n) + n;

/** The envelope's length for a body of n bytes (letterScript with face). */
export function envelopeLength(n: number, face: Face): number {
  const meta = pushesLength(metadataLength(n), true);
  const shown = "delegate" in face ? 2 + pushLen(delegateBytes(face.delegate).length) : 2 + pushLen(SVG_TYPE.length) + 1 + pushesLength(envelopeSvg(face.opens).length, false);
  return 33 + 1 + 1 + 1 + 4 + meta + shown + 1;
}

/** The reveal's vsize for a body of n bytes: one script-path input, one P2TR output (43 bytes), and
 * changeOutput more for its change back to the sender (outputVbytes; 0: none, as before the commit
 * funded a bump). */
export function revealVbytes(n: number, face: Face, changeOutput = 0): number {
  const env = envelopeLength(n, face);
  const base = 4 + 1 + 41 + 1 + 43 + changeOutput + 4;
  const witness = 2 + 1 + 65 + varintLen(env) + env + 34;
  return Math.ceil((base * 4 + witness) / 4);
}

/** The inscription's body for a letter of letterBytes (UTF-8) and a photo of photoBytes (0: none):
 * the header, then each as iv || AES-GCM (12 + 16 bytes more). Locked with a password (只给收信人,
 * lib/capsule.ts lockWithPassword), each carries the password's own header and tag inside as well. */
export const bodyBytes = (letterBytes: number, photoBytes: number, locked = false) =>
  HEADER_BYTES + 28 + letterBytes + (locked ? LOCK_LETTER_BYTES : 0) + (photoBytes > 0 ? 28 + photoBytes + (locked ? LOCK_PHOTO_BYTES : 0) : 0);

/** Commit and reveal together, in vbytes, for such a letter showing face; feeOutput is the service
 * fee's output in the commit (outputVbytes of the fee address; 0 for a 首封); locked: 只给收信人. The
 * reveal is counted with its change back to the sender (the bump room revealBudget funds), as the
 * larger P2TR output: the fee shown is the most that is paid (A1 on mainnet, 2026-11-09: shown
 * 1,761 sats, paid 1,860, the reveal's 43-vbyte change left out). */
export const inscriptionVbytes = (letterBytes: number, photoBytes: number, face: Face, feeOutput = 0, locked = false) =>
  commitVbytes(feeOutput) + revealVbytes(bodyBytes(letterBytes, photoBytes, locked), face, P2TR_OUTPUT_VBYTES);

// ---- spending the gift -------------------------------------------------------------------

/** The input that spends the gift through one leaf: 0 the recipient's (from H), 1 the refund. */
function giftInput(g: GiftKeys, utxo: Outpoint, leaf: 0 | 1) {
  const t = giftTaproot(g);
  const script = giftLeaves(g)[leaf];
  const entry = (t.tapLeafScript ?? []).find(([, s]) => hex.encode(s.slice(0, -1)) === hex.encode(script));
  if (!entry) throw new Error("no such leaf");
  return { txid: utxo.txid, index: utxo.vout, sequence: 0xfffffffd, witnessUtxo: { script: t.script, amount: BigInt(utxo.value) }, tapLeafScript: [entry] };
}

const lockOf = (g: GiftKeys, leaf: 0 | 1) => (leaf === 0 ? g.height : g.height + (g.refundBlocks ?? REFUND_BLOCKS));
/** A sweep's input in vbytes: the outpoint and sequence (41), and at a quarter its witness: the
 * signature, the ~40-byte leaf and a control block of 33 or 65 bytes. */
const SWEEP_INPUT_VBYTES = 85;
const SWEEP_BASE_VBYTES = 11; // version, counts, locktime, the segwit marker

/** The smallest output a node relays, by the kind of its script. */
const DUST: Record<string, number> = { tr: 330, wsh: 330, wpkh: 294, sh: 540, pkh: 546 };
/** The dust line for an output to address: 546 (the highest) when it can't be read. */
export function dustOf(address: string): number {
  try {
    return DUST[decodeAddress(address).type] ?? 546;
  } catch {
    return 546;
  }
}

/** A sweep's fee at feeRate sats/vB for that many gift coins, paid to `to` (a P2TR output until it is known). */
export function validateSweepFeeRate(feeRate: number): void {
  if (!Number.isFinite(feeRate) || feeRate <= 0 || feeRate > MAX_FEE_RATE)
    throw new Error(`feeRate must be positive and at most ${MAX_FEE_RATE} sat/vB`);
}
export const sweepFee = (feeRate: number, inputs = 1, to = "") => {
  validateSweepFeeRate(feeRate);
  return Math.ceil((SWEEP_BASE_VBYTES + outputVbytes(to) + inputs * SWEEP_INPUT_VBYTES) * feeRate);
};

/** What sweeping the coins at the gift address takes, in one transaction: the coins worth spending
 * at feeRate (one that costs more to spend than it holds, such as dust anyone may send to the
 * address, is left where it is), their sum, the fee, and what reaches `to`. enough: what reaches it
 * is above the dust line, so a node takes it. */
/** A claim or refund whose network fee is more than this share of the gift is confirmed first,
 * with the fee it will pay (app/capsule/gift, mobile/app/gift.tsx, mobile/app/chain/[fp].tsx). */
export const FEE_SHARE = 0.1;

export function sweepPlan(utxos: Outpoint[], feeRate: number, to = "") {
  validateSweepFeeRate(feeRate);
  if (utxos.some(u => !Number.isSafeInteger(u.value) || u.value <= 0 || !Number.isSafeInteger(u.vout) || u.vout < 0)) throw new Error("invalid UTXO amount or index");
  if (new Set(utxos.map(u => `${u.txid.toLowerCase()}:${u.vout}`)).size !== utxos.length) throw new Error("duplicate UTXO");
  const each = Math.ceil(SWEEP_INPUT_VBYTES * feeRate);
  const coins = utxos.filter((u) => u.value > each);
  const total = coins.reduce((n, u) => n + u.value, 0);
  if (!Number.isSafeInteger(total)) throw new Error("invalid UTXO total");
  const fee = sweepFee(feeRate, coins.length, to);
  const sent = total - fee;
  return { coins, total, fee, sent, left: utxos.length - coins.length, enough: coins.length > 0 && sent >= (to.trim() ? dustOf(to) : DUST.tr) };
}

function sweepTx(o: { keys: GiftKeys; utxos: Outpoint[]; to: string; feeRate: number; leaf?: 0 | 1 }) {
  const leaf = o.leaf ?? 0;
  const plan = sweepPlan(o.utxos, o.feeRate, o.to);
  if (!plan.enough) throw new Error("the gift is too small for this fee");
  const tx = new btc.Transaction({ ...OPTS, lockTime: lockOf(o.keys, leaf) });
  for (const u of plan.coins) tx.addInput(giftInput(o.keys, u, leaf));
  tx.addOutput({ script: outScript(o.to), amount: BigInt(plan.sent) });
  return { tx, plan };
}

/** The sweep: every coin at the gift address worth spending (sweepPlan), less the fee, to `to` in
 * one transaction, nLockTime at the leaf's height, each input signed with the 礼物钥匙 (or the
 * refund key). A node takes it once the tip is at or past that height. */
export function buildSweep(o: { keys: GiftKeys; utxos: Outpoint[]; secret: Uint8Array; to: string; feeRate: number; leaf?: 0 | 1 }) {
  const { tx, plan } = sweepTx(o);
  for (let i = 0; i < plan.coins.length; i++) signLeaf(tx, i, o.secret);
  return { hex: tx.hex, txid: tx.id, fee: plan.fee, sent: plan.sent, inputs: plan.coins.length };
}

/** The same sweep unsigned, as a PSBT (base64) for a wallet that holds the recipient's key; its
 * inputs are sweepPlan's coins, in order. */
export function sweepPsbt(o: { keys: GiftKeys; utxos: Outpoint[]; to: string; feeRate: number; leaf?: 0 | 1 }): string {
  return bytesToB64(sweepTx(o).tx.toPSBT());
}

/** A PSBT a wallet signed (sweepPsbt's), finished: each input's script-path witness written, ready to broadcast. */
export function finishSweep(signedB64: string) {
  const tx = btc.Transaction.fromPSBT(b64ToBytes(signedB64), OPTS);
  for (let i = 0; i < tx.inputsLength; i++) {
    const input = tx.getInput(i);
    if (input.finalScriptWitness) continue;
    const sig = input.tapScriptSig?.[0]?.[1];
    if (!sig) throw new Error("the wallet didn't sign the gift");
    const [cb, scriptVer] = input.tapLeafScript![0];
    tx.updateInput(i, { finalScriptWitness: [sig, scriptVer.slice(0, -1), btc.TaprootControlBlock.encode(cb)] }, true);
  }
  return { hex: tx.hex, txid: tx.id };
}

const bytesToB64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const b64ToBytes = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// ---- the commit, funded by the sender's wallet -------------------------------------------

export type WalletUtxo = Outpoint & { address: string; publicKey: string | null };

/** A coin of this many sats or fewer is left alone when paying: a wallet that holds inscriptions or
 * runes keeps them on such small coins, and spending one would hand it to the commit or the fee. */
export const SMALL_COIN = 1_000;
/** The wallet's coins a commit may spend: those above SMALL_COIN, on every network. */
export const plainCoins = <T extends { value: number }>(utxos: T[]): T[] => utxos.filter((u) => u.value > SMALL_COIN);
const INPUT_VBYTES: Record<string, number> = { tr: 58, wpkh: 68, sh: 91 };

function spendInfo(address: string, publicKey: string | null) {
  const out = decodeAddress(address);
  const script = btc.OutScript.encode(out);
  const key = publicKey ? hex.decode(publicKey) : null;
  if (out.type === "tr") return { kind: "tr", script, extra: key ? { tapInternalKey: key.length === 33 ? key.slice(1) : key } : {} };
  if (out.type === "wpkh") return { kind: "wpkh", script, extra: {} };
  if (out.type === "sh" && key) return { kind: "sh", script, extra: { redeemScript: btc.p2wpkh(key, TEST).script } };
  throw new Error("this wallet's address type can't fund a gift here");
}

/** The service fee a paid letter's commit pays (api/gift.py chain_fee): sats to the operator's address
 * on the gift network. */
/** A paid letter's service fee: the address its commit pays and the sats. With one address per letter
 * (api/xpub.py: derived from the operator's xpub), the rules' fee carries the branch's xpub and the
 * letter's its index, so the client checks the address it was given (feeAddressOk). */
export type ServiceFee = { address: string; sats: number; xpub?: string; index?: number };

const XPUB_VERSIONS = { xpub: { private: 0x0488ade4, public: 0x0488b21e }, tpub: { private: 0x04358394, public: 0x043587cf } };

/** The Taproot address of an x-only key (BIP86: no scripts) on the gift network n. */
export const keyAddress = (xonly: Uint8Array, n?: string | null) => btc.p2tr(xonly, undefined, btcNet(n)).address!;

/** The Taproot (BIP86) address at index under an extended public key (xpub: mainnet; tpub: a test
 * network), as api/xpub.py address_path derives it: the non-hardened child's key, tweaked with no
 * script tree. Throws on a key it can't read. */
export function feeAddressAt(xpub: string, index: number): string {
  const kind = xpub.trim().slice(0, 4) as keyof typeof XPUB_VERSIONS;
  if (!XPUB_VERSIONS[kind]) throw new Error("not an xpub or tpub");
  if (!Number.isInteger(index) || index < 0 || index >= 0x80000000) throw new Error("bad index");
  const key = HDKey.fromExtendedKey(xpub.trim(), XPUB_VERSIONS[kind]).deriveChild(index).publicKey;
  if (!key) throw new Error("no public key");
  return btc.p2tr(key.slice(1), undefined, kind === "xpub" ? btc.NETWORK : TEST).address!;
}

/** True when the fee a seal answered with pays the address the rules promise: derived from the rules'
 * branch xpub at the fee's index when there is one (then an undecipherable or absent index fails),
 * else the rules' address itself; with no address in the rules, nothing to check. */
export function feeAddressOk(fee: ServiceFee, rule: ServiceFee | null | undefined): boolean {
  if (!rule || !fee.address) return true;
  if (rule.xpub) {
    if (fee.index == null) return false;
    try {
      return feeAddressAt(rule.xpub, fee.index) === fee.address;
    } catch {
      return false;
    }
  }
  return !rule.address || fee.address === rule.address;
}

/** The commit PSBT (base64): wallet coins in; out, the commit address (gift + reveal fee), then a paid
 * letter's service fee (api/gift.py _check_fee looks for it in an output the reveal doesn't spend),
 * then change. So the wallet confirms once for all of it. Coins are picked largest first; the network
 * fee is at feeRate sats/vB. */
/** How many of a wallet's coins a commit takes, chosen as commitPsbt chooses them (the largest first,
 * until they cover out and the fee): the quote counts each one past the first, so a wallet whose
 * coins are split is shown what it will pay (a fee guarded only on its rate was not: 58 vB more an
 * input, 2,900 sats at 50 sat/vB). baseVbytes: the commit without inputs. */
export function commitInputs(values: number[], out: number, feeRate: number, baseVbytes: number, kind: "tr" | "wpkh" = "tr"): number {
  let total = 0, vbytes = baseVbytes, n = 0;
  for (const v of [...values].sort((a, b) => b - a)) {
    n++;
    total += v;
    vbytes += INPUT_VBYTES[kind];
    if (total >= out + Math.ceil(vbytes * feeRate)) break;
  }
  return Math.max(1, n);
}

export function commitPsbt(o: { utxos: WalletUtxo[]; commitAddress: string; amount: number; change: string; feeRate: number; service?: ServiceFee | null }) {
  const tx = new btc.Transaction(OPTS);
  const service = o.service && o.service.sats > 0 ? o.service : null;
  const out = o.amount + (service?.sats ?? 0);
  let total = 0, vbytes = 11 + P2TR_OUTPUT_VBYTES * 2 + (service ? outputVbytes(service.address) : 0);
  const dust = dustOf(o.change); // change under its script's dust line would be refused: it goes to the fee
  const used: WalletUtxo[] = [];
  for (const u of [...o.utxos].sort((a, b) => b.value - a.value)) {
    const info = spendInfo(u.address, u.publicKey);
    tx.addInput({ txid: u.txid, index: u.vout, witnessUtxo: { script: info.script, amount: BigInt(u.value) }, ...info.extra });
    used.push(u);
    total += u.value;
    vbytes += INPUT_VBYTES[info.kind];
    if (total >= out + Math.ceil(vbytes * o.feeRate) + dust) break;
  }
  const fee = Math.ceil(vbytes * o.feeRate);
  if (total < out + fee) throw new Error(`not enough coins: ${total} < ${out + fee}`);
  tx.addOutput({ script: outScript(o.commitAddress), amount: BigInt(o.amount) });
  if (service) tx.addOutput({ script: outScript(service.address), amount: BigInt(service.sats) });
  const change = total - out - fee;
  if (change >= dust) tx.addOutput({ script: outScript(o.change), amount: BigInt(change) });
  return { psbt: bytesToB64(tx.toPSBT()), inputs: used, fee };
}

/** A commit PSBT the wallet signed, finalized (if the wallet didn't) into a transaction to broadcast. */
/** Before the wallet signs a commit (mobile/src/seal.ts fund): the PSBT pays what was shown and
 * agreed to, and nothing else. Its outputs are the inscription's (commitAddress, amount), then the
 * service fee's when there is one, then at most one more, change to the wallet's own address; the
 * network fee, its inputs less its outputs, is the planned one (fee) or that plus change too small
 * to keep. Anything else, a fee or an address that didn't come from the plan, refuses the signature
 * (audit 2026-10-28 F1). */
export function checkCommit(psbtB64: string, want: { commitAddress: string; amount: number; change: string; fee: number; service?: ServiceFee | null }) {
  const tx = btc.Transaction.fromPSBT(b64ToBytes(psbtB64), OPTS);
  const net = netOfAddress(want.commitAddress); // the outputs are read on the commit's network
  const addressOf = (script: Uint8Array) => {
    try {
      return btc.Address(net).encode(btc.OutScript.decode(script));
    } catch {
      return null;
    }
  };
  const outs = Array.from({ length: tx.outputsLength }, (_, i) => {
    const o = tx.getOutput(i);
    return { address: addressOf(o.script!), value: Number(o.amount) };
  });
  const service = want.service && want.service.sats > 0 ? want.service : null;
  const must = [{ address: want.commitAddress, value: want.amount }, ...(service ? [{ address: service.address, value: service.sats }] : [])];
  const bad = (why: string) => new Error(`commit refused: ${why}`);
  if (outs.length < must.length || outs.length > must.length + 1) throw bad(`${outs.length} outputs, expected ${must.length} or ${must.length + 1}`);
  must.forEach((m, i) => {
    if (outs[i].address !== m.address || outs[i].value !== m.value) throw bad(`output ${i} pays ${outs[i].value} to ${outs[i].address}, expected ${m.value} to ${m.address}`);
  });
  const change = outs[must.length];
  if (change && change.address !== want.change) throw bad(`change goes to ${change.address}, not the wallet's ${want.change}`);
  let paid = 0;
  for (let i = 0; i < tx.inputsLength; i++) paid += Number(tx.getInput(i).witnessUtxo?.amount ?? 0n);
  const fee = paid - outs.reduce((n, o) => n + o.value, 0);
  // With no change output, change under the dust line went to the fee: that much more is allowed.
  if (fee < 0 || fee > want.fee + (change ? 0 : dustOf(want.change))) throw bad(`network fee ${fee}, expected ${want.fee}`);
  return { fee, change: change?.value ?? 0 };
}

export function finishCommit(signedB64: string) {
  const tx = btc.Transaction.fromPSBT(b64ToBytes(signedB64), OPTS);
  tx.finalize();
  return { hex: tx.hex, txid: tx.id };
}

// ---- broadcasting, once ------------------------------------------------------------------
// A broadcast's answer can be lost (a timeout, a dropped connection, a 5xx) after the node took the
// transaction. A retry then sends the same signed transaction again, and a node that has it already
// says so: that is a success. Signing anew would pay twice (the commit) or be refused for good (the
// reveal: the same txid with another witness).

/** Whether a node's refusal says it has the transaction already: in its mempool (the same, or the
 * same with another witness), or in a block. */
export const alreadySent = (why: string) =>
  /txn-already-(in-mempool|known)|txn-same-nonwitness-data-in-mempool|already in (the )?(mempool|block ?chain|utxo set)|"code"\s*:\s*-27\b/i.test(why);

/** A broadcast the network refused. stale: the explorer doesn't know the transaction and says its
 * coins are spent elsewhere or gone, so it can never confirm and may be made anew. */
export class BroadcastRefused extends Error {
  readonly stale: boolean;
  constructor(message: string, stale = false) {
    super(message);
    this.stale = stale;
  }
}

/** Broadcast a signed transaction, or find the network has it already (alreadySent, or the explorer
 * knows its txid): "sent" or "known". Throws BroadcastRefused otherwise. */
export async function sendOnce(chain: { broadcast: (hex: string) => Promise<string>; txHex: (txid: string) => Promise<string> }, tx: { hex: string; txid: string }): Promise<"sent" | "known"> {
  try {
    await chain.broadcast(tx.hex);
    return "sent";
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    if (alreadySent(why)) return "known";
    let seen: boolean | null = null; // null: the explorer couldn't say
    try {
      await chain.txHex(tx.txid);
      seen = true;
    } catch (x) {
      if (/^404\b|not found/i.test(x instanceof Error ? x.message : String(x))) seen = false;
    }
    if (seen) return "known";
    throw new BroadcastRefused(why, seen === false && /missingorspent|missing-?inputs|mempool-conflict/i.test(why));
  }
}

// ---- reading transactions ----------------------------------------------------------------

/** A raw transaction's id, inputs, outputs (with addresses on net: a test network's unless given) and
 * locktime, and the envelope in input 0's witness if any. */
export function describeTx(rawHex: string, net?: GiftNetwork) {
  const tx = btc.Transaction.fromRaw(hex.decode(rawHex), OPTS);
  const inputs = Array.from({ length: tx.inputsLength }, (_, i) => {
    const x = tx.getInput(i);
    return { txid: hex.encode(x.txid!), vout: x.index!, witness: x.finalScriptWitness ?? [] };
  });
  const outputs = Array.from({ length: tx.outputsLength }, (_, i) => {
    const o = tx.getOutput(i);
    let address: string | null = null;
    try {
      address = btc.Address(btcNet(net)).encode(btc.OutScript.decode(o.script!));
    } catch {}
    return { address, value: Number(o.amount) };
  });
  const w = inputs[0]?.witness ?? [];
  return { txid: tx.id, lockTime: tx.lockTime, inputs, outputs, inscription: w.length >= 3 ? parseInscription(w[w.length - 2]) : null };
}

// ---- 时间锁: what the recipient keeps ----------------------------------------------------

/** The 时间锁, packed into the card's QR and link (#g=…): everything the recipient needs, even
 * with unimap gone. gk (the 礼物钥匙) is there only when the gift is locked to a bearer key. */
export type Timelock = {
  v: 1;
  net: GiftNetwork;
  c: string; // the capsule's id on Satsworld
  to: string; // who it is for, as the sender wrote it
  h: number; // H
  a: number; // sats
  r: boolean; // the refund leaf is there
  rk: string; // recipient's x-only key, hex
  sk: string | null; // sender's x-only key, hex (refund)
  gk: string | null; // the 礼物钥匙, hex: whoever holds this card can claim from H
  ek?: string; // 只给收信人: the 礼物钥匙 locked under the letter's password instead (lib/capsule.ts lockSecret, base64url); then gk is null
  b: string; // the recipient's half of the backup key, base64url
  d: number; // drand quicknet round of the timelock
  s: string; // who sealed it (their Satsworld address)
  t: string | null; // the reveal's txid: the inscription is <t>i0 and the gift is <t>:0
  ct: string | null; // the commit's txid
  live?: true; // sealed on the demo site in its 真实 Signet mode (lib/signet.ts): the chain is real signet, not the demo's
  pw?: 1; // 只给收信人: the letter needs a password too (never the password itself)
  rb?: number; // the refund span it was sealed with (blocks after H); a card without it is looked for under each of REFUND_SPANS
};

export const timelockKeys = (x: Timelock, refundBlocks = x.rb): GiftKeys => ({ height: x.h, refund: x.r, recipient: hex.decode(x.rk), sender: x.sk ? hex.decode(x.sk) : null, refundBlocks, net: x.net });

/** A card's keys under each refund span it may have been sealed with, with each one's address: the
 * one whose address holds the gift is the card's. One entry when the card says its span (rb) or has
 * no refund leaf; else one for each of REFUND_SPANS. */
export const timelockSpans = (x: Timelock) =>
  (!x.r ? [REFUND_BLOCKS] : x.rb ? [x.rb] : refundSpansFor(x.net)).map((n) => {
    const keys = timelockKeys(x, n);
    return { refundBlocks: n, keys, address: giftTaproot(keys).address! };
  });
export const timelockAddress = (x: Timelock) => giftTaproot(timelockKeys(x)).address!;

export function packTimelock(x: Timelock): string {
  return b64url.encode(utf8.decode(JSON.stringify(x)));
}

export function unpackTimelock(packed: string): Timelock | null {
  const raw = packed.replace(/\s+/g, "");
  try {
    if (raw.startsWith("eyJ")) return validTimelock(JSON.parse(utf8.encode(b64url.decode(raw))) as Timelock);
  } catch {
    return null;
  }
  const read = decodeCode(packed);
  return read && "bytes" in read ? timelockFromBytes(read.bytes) : null;
}

function validTimelock(x: Timelock): Timelock | null {
  try {
    const hex64 = (s: unknown) => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
    if (x.v !== 1 || !isGiftNetwork(x.net) || !Number.isInteger(x.h) || x.h < 0 || x.h >= 500_000_000 || !Number.isInteger(x.a) || x.a < 0 || !hex64(x.rk) || (x.r && !hex64(x.sk))) return null; // h: a block height, as CLTV reads it (not a time)
    if ((x.gk != null && !hex64(x.gk)) || (x.t != null && !hex64(x.t)) || typeof x.b !== "string" || b64url.decode(x.b).length !== 32) return null;
    if (x.gk != null && hex.encode(xonlyOf(hex.decode(x.gk))) !== x.rk) return null; // the key must be the leaf's
    if (x.ek !== undefined && (typeof x.ek !== "string" || x.gk != null || x.pw !== 1 || b64url.decode(x.ek).length !== SECRET_LOCK_BYTES)) return null;
    if (x.live !== undefined && (x.live !== true || x.net !== "signet")) return null;
    if (x.rb !== undefined && (!Number.isInteger(x.rb) || x.rb < 1 || x.h + x.rb >= 500_000_000)) return null; // a block height, as CLTV reads it
    if (x.rb !== undefined && !refundSpansFor(x.net).includes(x.rb)) return null; // only a span a gift is sealed with on its network
    return x;
  } catch {
    return null;
  }
}

// The card in bytes, for its text backup and its link (lib/giftcode.ts): what reading and claiming
// need, without the sealer's address (s) or the commit (ct), which the page finds on Satsworld or the
// chain. Version byte 2, then the network, a flags byte, and the fields in a fixed order.
const CODE_V = 2;
const F = { r: 1, live: 2, pw: 4, t: 8, rb: 16, sk: 32, gk: 64, ek: 128 } as const;

function timelockBytes(x: Timelock): Uint8Array {
  const out: number[] = [CODE_V, NETWORKS.indexOf(x.net)];
  const flags = (x.r ? F.r : 0) | (x.live ? F.live : 0) | (x.pw ? F.pw : 0) | (x.t ? F.t : 0) | (x.rb !== undefined ? F.rb : 0) | (x.sk ? F.sk : 0) | (x.gk ? F.gk : 0) | (x.ek ? F.ek : 0);
  out.push(flags);
  const str = (v: string) => {
    let b = new TextEncoder().encode(v);
    while (b.length > 255) b = new TextEncoder().encode((v = [...v].slice(0, -1).join("")));
    out.push(b.length, ...b);
  };
  const u32 = (n: number) => out.push((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
  const varint = (n: number) => {
    do {
      const low = n % 128;
      n = Math.floor(n / 128);
      out.push(low | (n ? 128 : 0));
    } while (n);
  };
  str(x.c);
  str(x.to);
  u32(x.h);
  varint(x.a);
  u32(x.d);
  if (x.rb !== undefined) varint(x.rb);
  out.push(...hex.decode(x.rk));
  if (x.sk) out.push(...hex.decode(x.sk));
  if (x.gk) out.push(...hex.decode(x.gk));
  if (x.ek) out.push(...b64url.decode(x.ek));
  out.push(...b64url.decode(x.b));
  if (x.t) out.push(...hex.decode(x.t));
  return Uint8Array.from(out);
}

function timelockFromBytes(b: Uint8Array): Timelock | null {
  try {
    let i = 0;
    const take = (n: number) => {
      if (i + n > b.length) throw new Error("short");
      return b.slice(i, (i += n));
    };
    const byte = () => take(1)[0];
    const str = () => new TextDecoder("utf-8", { fatal: true }).decode(take(byte()));
    const u32 = () => take(4).reduce((n, v) => n * 256 + v, 0);
    const varint = () => {
      let n = 0, mul = 1, v;
      do {
        v = byte();
        n += (v & 127) * mul;
        mul *= 128;
      } while (v & 128 && mul < 2 ** 56);
      return n;
    };
    if (byte() !== CODE_V) return null;
    const net = NETWORKS[byte()];
    const flags = byte();
    const c = str(), to = str(), h = u32(), a = varint(), d = u32();
    const rb = flags & F.rb ? varint() : undefined;
    const rk = hex.encode(take(32));
    const sk = flags & F.sk ? hex.encode(take(32)) : null;
    const gk = flags & F.gk ? hex.encode(take(32)) : null;
    const ek = flags & F.ek ? b64url.encode(take(SECRET_LOCK_BYTES)) : undefined;
    const bh = b64url.encode(take(32));
    const t = flags & F.t ? hex.encode(take(32)) : null;
    if (i !== b.length) return null;
    const x: Timelock = { v: 1, net, c, to, h, a, r: !!(flags & F.r), rk, sk, gk, b: bh, d, s: "", t, ct: null };
    if (ek !== undefined) x.ek = ek;
    if (flags & F.live) x.live = true;
    if (flags & F.pw) x.pw = 1;
    if (rb !== undefined) x.rb = rb;
    return validTimelock(x);
  } catch {
    return null;
  }
}

/** How many rows a card's code has, from its first rows (lib/giftcode.ts leadingBytes): its flags and the
 * lengths it carries say how long the rest is. Null until enough of it is in. */
export function codeRows(prefix: Uint8Array): number | null {
  let i = 0;
  const need = (n: number) => {
    if (i + n > prefix.length) throw new Error("more");
    i += n;
  };
  const byte = () => (need(1), prefix[i - 1]);
  const varint = () => {
    while (byte() & 128);
  };
  try {
    if (byte() !== CODE_V) return null;
    byte();
    const flags = byte();
    need(byte()); // c
    need(byte()); // to
    need(4); // h
    varint(); // a
    need(4); // d
    if (flags & F.rb) varint();
    const rest = 32 + (flags & F.sk ? 32 : 0) + (flags & F.gk ? 32 : 0) + (flags & F.ek ? SECRET_LOCK_BYTES : 0) + 32 + (flags & F.t ? 32 : 0);
    return rowsFor(i + rest);
  } catch {
    return null;
  }
}

/** The card's text backup: rows of the code (lib/giftcode.ts), each without spaces. */
export const timelockCode = (x: Timelock): string[] => encodeCode(timelockBytes(x));

/** Who can claim the gift from H: whoever holds the card (a plain 礼物钥匙 in it), whoever holds it
 * and knows the letter's password (the 礼物钥匙 locked, 只给收信人), or only the recipient's wallet
 * (no private key on the card at all). */
export type GiftHolder = "link" | "password" | "wallet";
export const giftHolder = (x: Pick<Timelock, "gk" | "ek">): GiftHolder => (x.gk ? "link" : x.ek ? "password" : "wallet");

/** The 礼物钥匙 locked under password for the card's ek, bound to the leaf's key. */
export const lockGiftKey = async (secret: Uint8Array, password: string) => b64url.encode(await lockSecret(secret, password, xonlyOf(secret)));

/** The card's 礼物钥匙: as it is, or opened with password; throws WrongPassword for a wrong one, and
 * null when the gift is locked to a wallet's key (no key on the card). */
export async function giftSecret(x: Timelock, password?: string | null): Promise<Uint8Array | null> {
  if (x.gk) return hex.decode(x.gk);
  if (!x.ek) return null;
  if (!password) throw new WrongPassword("a password is needed");
  const secret = await unlockSecret(b64url.decode(x.ek), password, hex.decode(x.rk));
  if (hex.encode(xonlyOf(secret)) !== x.rk) throw new WrongPassword("not this gift's key");
  return secret;
}

/** The x-only key a wallet would sign a gift's leaf with, when it is checked to be the key of the
 * wallet's own Taproot address (tb1p on a test network, bc1p on mainnet): the address is BIP-86's tweak of that key with no
 * scripts, so the wallet holds its private key; it is the untweaked key UniSat, Xverse and OKX give
 * as the account's public key and sign a script leaf with (the claim asks UniSat and OKX for that
 * with disableTweakSigner). Null for any other address (P2WPKH, P2SH) or a key that isn't its. */
export function walletGiftKey(address: string | null | undefined, publicKey: string | null | undefined): string | null {
  const k = parseXonly(publicKey);
  const a = (address ?? "").trim();
  if (!k || !/^(tb1p|bc1p)/.test(a)) return null;
  try {
    return btc.p2tr(k, undefined, netOfAddress(a)).address === a ? hex.encode(k) : null;
  } catch {
    return null;
  }
}

/** Whether key (x-only hex) is the key of a Taproot address (on any network): true or false, or null
 * when the address isn't a Taproot one (nothing to check it against). */
export function keyMatchesAddress(key: string, address: string): boolean | null {
  const k = parseXonly(key), s = scriptOf(address);
  if (!k || !s || s.length !== 34 || s[0] !== 0x51) return null;
  return hex.encode(btc.p2tr(k, undefined, TEST).script) === hex.encode(s);
}

/** The 时间锁 from a link's fragment: #g=<packed>. */
export function timelockFromHash(hash: string): Timelock | null {
  const m = hash.replace(/^#/, "").match(/(?:^|&)g=([A-Za-z0-9_-]+)(?:&|$)/); // the old base64 card or the code
  return m ? unpackTimelock(m[1]) : null;
}
