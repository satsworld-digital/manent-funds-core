// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// 礼物, from the write page's side: everything made in the browser when a capsule with a gift is
// sealed (lib/gift.ts has the pieces), and the draft kept in localStorage until the gift is funded,
// so a reload between paying 封存 and locking the sats loses nothing. 上链的信 (a letter inscribed
// without a gift, api/capsule.py onchain()) is made the same way and funded by the same GiftFund:
// its reveal sends POSTAGE to the recipient's address, or back to the sender's own. Either way the
// inscription shows an envelope (lib/gift.ts Face): the operator's shared one by delegate when the
// rules name it (envelope), else the small SVG saying the block it opens at; the letter rides in the
// metadata. A paid letter's draft also carries its service fee (the seal's answer, api/gift.py
// chain_fee), paid as one more output of the same commit: one wallet confirmation in all.

import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hex, utf8 } from "@scure/base";

import type { GiftRules } from "./api";
import { timeAtHeight } from "./blocktime.ts";
import { blocksUntil, passwordProblem, openLetter, unlockLetter } from "./capsule.ts";
import { roundAtOrAfter, roundTime, tlockEncrypt } from "./drand.ts";
import {
  b64url,
  CONTENT_TYPE,
  encodeContent,
  LEGACY_CONTENT_TYPE,
  type Face,
  giftLine,
  giftTaproot,
  inscriptionScript,
  inscriptionVbytes,
  INSCRIPTION_ID,
  joinKey,
  keyMatchesAddress,
  isMainnet,
  isNetAddress,
  letterLine,
  letterScript,
  lockGiftKey,
  newSecret,
  POSTAGE,
  REFUND_BLOCKS,
  refundSpansFor,
  refundBlocksFor,
  timelockCode,
  parseXonly,
  splitKey,
  type GiftNetwork,
  type Outpoint,
  type ServiceFee,
  type Timelock,
  walletGiftKey,
  xonlyOf,
} from "./gift.ts";
import { t } from "./i18n/index.ts";

/** A letter's secrets from the sender's wallet key (the app: mobile/src/wallet.ts letterSecrets), so a
 * phone that lost its files can make them again from the 12 words: the link's half R, the reveal's
 * one-time key and the 礼物钥匙, each tied to the letter by its fingerprint. 只给收信人's 礼物钥匙 has
 * its own label, which tells a recovered gift that a password guards it. The letter's own key stays
 * random, so Satsworld's half S still says nothing; without a wallet key (the website) all of it is random. */
export type Derive = (label: "link-half" | "reveal-secret" | "gift-key" | "gift-key-locked") => Uint8Array;
export function deriver(walletSecret: Uint8Array, fingerprint: string): Derive {
  return (label) => {
    // A secp256k1 key must be below the group order: the rare 32 bytes that aren't are derived again.
    for (let i = 0; ; i++) {
      const out = hkdf(sha256, walletSecret, utf8.decode("manent/v1"), utf8.decode(`${label}:${fingerprint}${i ? `#${i}` : ""}`), 32);
      if (label === "link-half") return out;
      try {
        xonlyOf(out);
        return out;
      } catch {}
    }
  };
}

/** A gift's 时间锁 card made again from the sender's wallet (mobile/src/recover.ts), for a phone that
 * lost it: the 礼物钥匙 from the words is the gift's when the gift's address comes out of it. null:
 * not derived (sealed on the website, or before the app derived it); "password": 只给收信人, whose
 * card holds the key locked under the letter's password, which only the sender knows. */
export function remadeCard(o: {
  capsule: { id: string; recipient: string; author: string };
  gift: { network: GiftNetwork; sats: number; height: number; refund: boolean; address: string; reveal_txid: string | null; commit_txid?: string | null; live?: boolean };
  round: number; // the drand round, from the inscription
  senderKey: Uint8Array | null; // the wallet's x-only key: the refund leaf's
  derive: Derive;
}): Timelock | "password" | null {
  const g = o.gift, sk = g.refund ? o.senderKey : null;
  if (g.refund && !sk) return null;
  // The refund span the gift's address was made with, any of REFUND_SPANS: the card records it.
  const spans = g.refund ? refundSpansFor(g.network) : [REFUND_BLOCKS];
  const span = (gk: Uint8Array) => spans.find((n) => giftTaproot({ height: g.height, recipient: xonlyOf(gk), sender: sk, refund: g.refund, refundBlocks: n, net: g.network }).address === g.address);
  if (span(o.derive("gift-key-locked"))) return "password";
  const gk = o.derive("gift-key");
  const rb = span(gk);
  if (!rb) return null;
  return {
    v: 1, net: g.network, c: o.capsule.id, to: o.capsule.recipient, h: g.height, a: g.sats, r: g.refund, rk: hex.encode(xonlyOf(gk)), sk: sk ? hex.encode(sk) : null,
    gk: hex.encode(gk), b: b64url.encode(o.derive("link-half")), d: o.round, s: o.capsule.author, t: g.reveal_txid, ct: g.commit_txid ?? null, ...(g.live ? { live: true as const } : {}), ...(g.refund ? { rb } : {}),
  };
}

/** What the sender picked on the write page. */
export type GiftChoice = { on: boolean; sats: number; custom: string; refund: boolean; recipientKey: string; senderKey: string };
export const NO_GIFT: GiftChoice = { on: false, sats: 100_000, custom: "", refund: true, recipientKey: "", senderKey: "" };

/** A gift (or an inscribed letter) sealed but maybe not yet funded: the reveal's one-time key and the
 * inscription's body stay in this browser until both transactions are out. */
export type GiftDraft = {
  capsuleId: string;
  network: GiftNetwork;
  esplora: string;
  address: string; // the gift address; a letter's postage address, or "" for the sender's own (their wallet's, when funding)
  sats: number; // the gift; a letter's postage
  revealSecret: string; // hex
  body: string; // base64url of the capsule's body (encodeContent), carried in the inscription's metadata
  face?: Face; // what the inscription shows; a draft saved before there was one is built as then (content = body)
  ctype?: string; // the content type it is inscribed under (lib/gift.ts CONTENT_TYPE); a draft saved before 2026-11-09 without one: unimap's, as its commit was made to
  timelock?: Timelock; // a gift's 时间锁
  letter?: { half: string; live?: true }; // an inscribed letter: the link's half of its key (base64url); live: 真实 Signet
  fee?: ServiceFee; // a paid letter: its service fee, one more output of the commit (address "": the wallet's own, the demo's until it has a fee address)
  saved?: true; // a gift's 时间锁 was saved (opened or copied, and said so): nothing is paid before it, as it holds the 礼物钥匙
  commitTx?: { hex: string; txid: string; value: number }; // the commit as signed, kept before it goes out: a retry sends this one, never a second payment
  revealTx?: { hex: string; txid: string }; // the reveal as signed, the same way (signed again, its witness would differ)
  commit?: Outpoint; // broadcast already
  reveal?: string; // its txid, broadcast already
  change?: string; // the sender's own address the reveal's change goes to (lib/gift.ts buildReveal); a draft without it funds the reveal the old way
  revealRate?: number; // sats/vB the reveal was paid at
  revealFee?: number; // the fee the reveal out there pays: a bump (lib/gift.ts bumpReveal) must beat it
  done?: boolean; // the txids reached Satsworld
  recipientWallet?: true; // explicit non-bearer mode for new password-protected gifts
  locked?: true; // 只给收信人: the letter needs a password too (lib/capsule.ts lockWithPassword); the password is never kept
  forgot?: true; // sealed and confirmed: the reveal's key and the 礼物钥匙 were dropped from here (forgetSecrets)
  keyDropped?: true; // forgetSecrets took the 时间锁's 礼物钥匙 out: the card here is no longer the recipient's, so it isn't offered
};

/** The draft on another commit (the wallet replaced the first, RBF): everything derived from the old one
 * goes with it in the same save (the reveal out, its fee, done, the card's txids), so a failure right
 * after can't leave a new commit beside an old reveal's fee, which a later bump would take as spent (audit 2026-11-02 R2-2). */
export function onCommit(d: GiftDraft, commit: Outpoint): GiftDraft {
  const { reveal: _r, revealFee: _f, revealTx: _t, done: _d, ...rest } = d;
  return { ...rest, commit, ...(d.timelock ? { timelock: { ...d.timelock, ct: commit.txid, t: null } } : {}) };
}

/** A draft once its reveal is confirmed: the reveal's one-time key and a 礼物钥匙 kept in plain
 * (timelock.gk) are dropped, so this browser's storage stops holding a bearer key to the gift for good
 * (audit 2026-11-01). The 时间锁 was saved before anything was paid (draft.saved), so the card the
 * recipient holds is the one copy; the txids, the link's half and a password-locked key stay. */
export function forgetSecrets(d: GiftDraft): GiftDraft {
  const { revealSecret: _, revealTx: _r, commitTx: _c, ...rest } = d;
  return { ...rest, revealSecret: "", ...(d.timelock ? { timelock: { ...d.timelock, gk: null } } : {}), ...(d.timelock?.gk ? { keyDropped: true as const } : {}), forgot: true };
}

/** The draft as a file to keep (下载备份) before its commit goes out: with it, the reveal can be made
 * again from any browser if this one loses its storage, so the sats sent to the commit address are
 * never stranded. It holds the reveal's key and, for a gift, the 礼物钥匙: as private as the card. */
export function draftBackup(d: GiftDraft): { name: string; text: string } {
  return {
    name: `satsworld-${d.letter ? "letter" : "gift"}-${d.capsuleId}.json`,
    text: JSON.stringify({ kind: "satsworld-gift-draft", v: 1, note: "Keep private: this file holds the reveal key (and a gift's key). Satsworld keeps no copy.", draft: d }, null, 2),
  };
}

/** How far the explorer's tip may be from the rules' before sealing refuses: a block or two of lag
 * either way is normal; much more and H, the block the gift and letter open at, would come from a
 * chain the client doesn't see (audit 2026-11-01). */
export const TIP_SLACK = 6;

/** A chainTip for checkTip: the first ask goes to the explorer the rest of sealing uses, a second one
 * (checkTip's re-ask when the first lagged) to the backup, when there is one. */
export function tipThenBackup(first: () => Promise<number>, backup?: () => Promise<number>): () => Promise<number> {
  let asked = 0;
  return () => (asked++ > 0 && backup ? backup() : first());
}

/** Before H is worked out from the rules' tip: the trusted explorer's own tip (chainTip) agrees with
 * it within TIP_SLACK blocks. Throws a message for the page otherwise, or when the explorer can't say. */
export async function checkTip(rules: Pick<GiftRules, "tip" | "network">, chainTip: () => Promise<number>): Promise<number> {
  if (rules.tip == null) throw new Error(noTip(rules.network));
  let seen: number;
  try {
    seen = await chainTip();
  } catch {
    throw new Error(noTip(rules.network));
  }
  if (!Number.isInteger(seen) || seen <= 0) throw new Error(noTip(rules.network));
  // An explorer that lags is asked once more before sealing is refused: its first answer can be one a
  // cache kept (2026-11-10: the app read 975,251 an hour after it was the tip, the server 975,259).
  if (Math.abs(seen - rules.tip) > TIP_SLACK) seen = await chainTip().then((n) => (Number.isInteger(n) && n > 0 ? n : seen), () => seen);
  if (Math.abs(seen - rules.tip) > TIP_SLACK)
    throw new Error(t("Satsworld 提供的区块高度 {server} 与区块浏览器显示的 {seen} 差异过大，本次未封存。请稍后重试；若问题持续，请联系我们。", { server: rules.tip.toLocaleString("en-US"), seen: seen.toLocaleString("en-US") }));
  return seen;
}

const KEY = (id: string) => `unimap.gift.${id}`;
/** Every draft this browser keeps (unimap.gift.*), for forgetting the secrets of the confirmed ones (sweepSecrets). */
export function allDrafts(): GiftDraft[] {
  const out: GiftDraft[] = [];
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k?.startsWith("unimap.gift.")) continue;
      const d = loadDraft(k.slice("unimap.gift.".length));
      if (d) out.push(d);
    }
  } catch {}
  return out;
}

/** The sealed-and-confirmed drafts' secrets dropped (forgetSecrets), wherever the sender goes next, not
 * only on a letter's own page: confirmed(id) says whether the letter's reveal is in a block (asked of
 * unimap for each draft that is done and not forgotten yet). The ids forgotten (audit 2026-11-01 M3). */
export async function sweepSecrets(confirmed: (capsuleId: string) => Promise<boolean>): Promise<string[]> {
  const gone: string[] = [];
  for (const d of allDrafts()) {
    if (!d.done || d.forgot || !d.reveal) continue;
    if (d.timelock && !d.saved && !d.keyDropped) continue; // a gift card not saved yet: its 礼物钥匙 stays (TimelockSave)
    if (!(await confirmed(d.capsuleId).catch(() => false))) continue;
    if (saveDraft(forgetSecrets(d))) gone.push(d.capsuleId);
  }
  return gone;
}

export function loadDraft(capsuleId: string): GiftDraft | null {
  try {
    const raw = localStorage.getItem(KEY(capsuleId));
    return raw ? (JSON.parse(raw) as GiftDraft) : null;
  } catch {
    return null;
  }
}
/** Keeps the draft; false when the browser refused (storage full or off), which fundDraft treats as
 * a stop before anything is broadcast (audit 2026-10-28 F3). */
/** The write page's letter (app/capsule/page.tsx LetterDraft), kept in this browser until its payment is out. */
export const LETTER_DRAFT_KEY = "unimap.capsule.draft";
/** The letter registered as capsuleId was paid (its commit is out), or not and dropped: the write page
 * lets it go (paid), or keeps it to seal again (its sealing mark taken off). */
export function letterSent(capsuleId: string, paid: boolean) {
  for (const key of [LETTER_DRAFT_KEY, `${LETTER_DRAFT_KEY}.contest`]) {
    try {
      const raw = localStorage.getItem(key);
      const d = raw ? (JSON.parse(raw) as { sealing?: string }) : null;
      if (d?.sealing !== capsuleId) continue;
      if (paid) { localStorage.removeItem(key); continue; }
      const { sealing: _, ...rest } = d;
      localStorage.setItem(key, JSON.stringify(rest));
    } catch {}
  }
}

/** A letter never paid and dropped (放弃这封信, or gone from unimap): nothing of it was sent, so nothing here is needed. */
export function dropDraft(capsuleId: string) {
  try {
    localStorage.removeItem(KEY(capsuleId));
  } catch {}
}

export function saveDraft(d: GiftDraft): boolean {
  try {
    localStorage.setItem(KEY(d.capsuleId), JSON.stringify(d));
    return true;
  } catch {
    return false;
  }
}

/** The draft's ord envelope. A draft from before faces (its commit maybe paid already, to the
 * envelope as it was then) keeps the body as the content; one from before manent's name keeps unimap's. */
export const envelopeOf = (d: GiftDraft) => {
  const type = d.ctype ?? LEGACY_CONTENT_TYPE;
  return d.face ? letterScript(xonlyOf(hex.decode(d.revealSecret)), b64url.decode(d.body), d.face, type) : inscriptionScript(xonlyOf(hex.decode(d.revealSecret)), type, b64url.decode(d.body));
};

/** What a letter opening at block height shows: its envelope style's own inscription when the rules
 * name one (envelopes), else the shared envelope (envelope), else the SVG. */
export const faceOf = (rules: Pick<GiftRules, "envelope" | "envelopes">, height: number, style?: string | null): Face => {
  const id = (style ? rules.envelopes?.[style] : null) ?? rules.envelope;
  return id && INSCRIPTION_ID.test(id) ? { delegate: id } : { opens: height };
};

const b64ToBytes = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** The gift's amount from the choice: a tier, or the custom box when it has something in it. */
export const chosenSats = (c: GiftChoice) => (c.custom.trim() ? Number(c.custom.replace(/[,\s_]/g, "")) : c.sats);

/** Everything a gift needs at sealing time, from the letter already encrypted under key (base64url):
 * the gift's keys and address, H from the gift network's tip and the opening time, the letter key
 * timelocked to drand and split in two, and the inscription's body. Returns what goes to the API
 * (the server's half as the capsule's key, the gift fields, the signed line) and a draft without
 * its capsule id. Throws a message for the page if the choice can't be sealed. */
export async function prepareGift(o: {
  rules: GiftRules;
  choice: GiftChoice;
  walletKey: string | null; // the sender's wallet public key, for the refund leaf
  refundAddress: string | null; // the sender's own Taproot address on the gift network: the refund key must be its (untweaked) key
  chainTip: () => Promise<number>; // the trusted explorer's tip, checked against the rules' (checkTip)
  key: string; // the letter's AES key, base64url
  style?: string | null; // the envelope style: which envelope inscription the letter shows (faceOf)
  ciphertext: string; // base64
  photo: string | null; // base64
  fingerprint: string;
  openAt: number;
  now: number;
  recipient: string;
  author: string;
  locked?: boolean; // 只给收信人: the 时间锁 says a password is needed too
  password?: string | null; // 只给收信人's password: a 礼物钥匙 goes in the 时间锁 locked under it (never kept)
  derive?: Derive; // the app's: the secrets from the wallet (deriver), else random
}) {
  if (!o.locked || !o.password || passwordProblem(o.password)) {
    throw new Error(t("附赠 BTC 必须设置足够强度的口令，请返回修改。"));
  }
  const opened = await openLetter(o.ciphertext, o.key, o.photo);
  if (!("locked" in opened)) throw new Error(t("附赠 BTC 的书信必须使用口令加密，请返回重新封存。"));
  await unlockLetter(opened.locked, o.password);
  const r = o.rules, c = o.choice;
  if (r.tip == null) throw new Error(noTip(r.network));
  await checkTip(r, o.chainTip);
  const sats = chosenSats(c);
  if (!Number.isInteger(sats) || sats < r.min_sats) throw new Error(t("礼物至少 {n} 聪。", { n: r.min_sats.toLocaleString("en-US") }));
  if (sats > r.max_sats) throw new Error(isMainnet(r.network) ? t("礼物最多 {n} 聪。", { n: r.max_sats.toLocaleString("en-US") }) : t("测试网上的礼物最多 {n} 聪。", { n: r.max_sats.toLocaleString("en-US") }));
  let giftSecret: Uint8Array | null = null, recipientKey: Uint8Array;
  if (c.recipientKey.trim()) {
    const k = parseXonly(c.recipientKey);
    if (!k) throw new Error(t("收信人公钥格式不正确，应为 64 或 66 位十六进制字符。"));
    // Written to a Taproot address with some other key: likely a slip that would lock the gift where the
    // address's wallet can't sign. Refused rather than sealed.
    if (keyMatchesAddress(c.recipientKey, o.recipient) === false) throw new Error(t("此公钥与收信地址不匹配。请收信人重新从钱包获取公钥，不要填写地址中的字符。"));
    recipientKey = k;
  } else {
    giftSecret = o.derive ? o.derive(o.locked ? "gift-key-locked" : "gift-key") : newSecret();
    recipientKey = xonlyOf(giftSecret);
  }
  let senderKey: Uint8Array | null = null;
  if (c.refund) {
    senderKey = parseXonly(c.senderKey.trim() || o.walletKey);
    const prefix = isMainnet(r.network) ? "bc1p" : "tb1p";
    if (!senderKey && !o.refundAddress)
      throw new Error(t("没能从钱包拿到地址：钱包可能断开了和本网站的连接。请退出登录，用钱包重新连接后再封存。"));
    if (!senderKey)
      throw new Error(t("当前钱包地址 {address} 不支持礼物取回。请在钱包中切换至以 {prefix} 开头的 Taproot 地址后重新登录。", { address: o.refundAddress!, prefix }));
    // The refund leaf is signed by the sender's wallet a year after H: its key must be the one behind
    // the sender's own Taproot address (as the recipient's is checked, lib/gift.ts walletGiftKey), or
    // the refund could never be signed. A pasted key that isn't is refused.
    const own = o.refundAddress && isNetAddress(o.refundAddress, r.network) ? o.refundAddress : null;
    if (!own) throw new Error(t("随信附送比特币需要 Taproot 地址（{prefix} 开头），钱包没有提供。请在钱包里切换到 Taproot 账户，重新连接后再封存。", { prefix }));
    if (!walletGiftKey(own, hex.encode(senderKey)))
      throw new Error(c.senderKey.trim() ? t("取回公钥与钱包的 Taproot 地址不匹配，无法用于取回签名。请清空此项，使用钱包自己的公钥。") : t("钱包公钥与其 Taproot 地址不匹配，无法用于取回签名。请在钱包里切换到 Taproot 账户，重新连接后再封存。"));
  }
  const height = r.tip + blocksUntil(o.openAt, o.now, r.block_seconds);
  // A year; on a test network 10 blocks, to try taking back, once Satsworld's rules say so (a server
  // from before takes only the year). Never shorter on mainnet, whatever the rules say.
  const refundBlocks = r.refund_blocks === refundBlocksFor(r.network) ? r.refund_blocks : REFUND_BLOCKS;
  const keys = { height, recipient: recipientKey, sender: senderKey, refund: c.refund, refundBlocks, net: r.network };
  const address = giftTaproot(keys).address!;
  const round = roundAtOrAfter(timeAtHeight(height, r.tip, o.now, r.block_seconds));
  const { tlock, server, half, revealSecret, body } = await sealKey(r.network, height, round, o);
  // 只给收信人: the 礼物钥匙 is locked under the letter's password, so the link alone can't claim the gift.
  if (o.locked && !o.password) throw new Error(t("请先为「只给收信人」设置口令。"));
  const ek = giftSecret && o.locked ? await lockGiftKey(giftSecret, o.password!) : null;
  const timelock: Timelock = {
    v: 1, net: r.network, c: "", to: o.recipient, h: height, a: sats, r: c.refund, rk: hex.encode(recipientKey), sk: senderKey ? hex.encode(senderKey) : null,
    gk: giftSecret && !ek ? hex.encode(giftSecret) : null, ...(ek ? { ek } : {}), b: b64url.encode(half), d: round, s: o.author, t: null, ct: null,
    ...(r.live ? { live: true as const } : {}),
    ...(o.locked ? { pw: 1 as const } : {}),
    ...(c.refund ? { rb: refundBlocks } : {}),
  };
  const gift = {
    network: r.network, sats, height, refund: c.refund, recipient_key: hex.encode(recipientKey), sender_key: senderKey ? hex.encode(senderKey) : null,
    bearer: giftSecret != null, address, drand_round: round, tlock,
    ...(r.live ? { live: true } : {}), // only the demo's 真实 Signet sets it (lib/signet.ts); the API has no such field
  };
  return {
    serverHalf: b64url.encode(server),
    gift,
    line: giftLine({ sats, address, height, network: r.network }),
    draft: { network: r.network, esplora: r.esplora, address, sats, revealSecret: hex.encode(revealSecret), body: b64url.encode(body), face: faceOf(r, height, o.style), ctype: CONTENT_TYPE, timelock, ...(giftSecret == null ? { recipientWallet: true as const } : {}),
      ...(o.locked ? { locked: true as const } : {}) } satisfies Omit<GiftDraft, "capsuleId">,
  };
}

/** The key's timelock and split, a one-time reveal key and the inscription's body: what a gift and an
 * inscribed letter both need. */
async function sealKey(net: GiftNetwork, height: number, round: number, o: { key: string; ciphertext: string; photo: string | null; fingerprint: string; derive?: Derive }) {
  const letterKey = b64url.decode(o.key);
  const tlock = await tlockEncrypt(round, letterKey);
  // Derived, R is the link's half and Satsworld's half S = key xor R: S is as random as the key.
  const { server, recipient: half } = o.derive ? splitKey(letterKey, Uint8Array.from(joinKey(letterKey, o.derive("link-half")))) : splitKey(letterKey);
  const body = encodeContent({ net, h: height, round, tlock, fingerprint: o.fingerprint, letter: b64ToBytes(o.ciphertext), photo: o.photo ? b64ToBytes(o.photo) : null });
  return { tlock, server, half, revealSecret: o.derive ? o.derive("reveal-secret") : newSecret(), body };
}

/** The recipient's label as an address the reveal can pay (a P2WPKH or P2TR address on the gift
 * network net: tb1 on a test network, bc1 on mainnet, as api/gift.py check_letter takes), else null:
 * the postage then goes back to the sender. */
export function postageAddress(recipient: string, net?: GiftNetwork | null): string | null {
  const a = recipient.trim().toLowerCase();
  const hrp = isMainnet(net) ? "bc1" : "tb1";
  return new RegExp(`^${hrp}(q[02-9ac-hj-np-z]{38}|p[02-9ac-hj-np-z]{58})$`).test(a) ? a : null;
}

/** The page's words for a tip it can't see, on the gift network. */
const noTip = (net: GiftNetwork) => (isMainnet(net) ? t("暂无法获取比特币最新区块，请稍后重试。") : t("暂无法获取测试网最新区块，请稍后重试。"));

/** Everything an inscribed letter without a gift needs at sealing time (上链的信): the gift network's
 * block at the opening time (written in the inscription), the key timelocked to drand's round at
 * the opening time and split in two, the postage address (the recipient's, when the label is an
 * address on the gift network; else "", the sender's own when funding), and the inscription's body.
 * Returns what goes to the API (the server's half as the key, chain, the signed line), the link's
 * half, and a draft without its capsule id (locked: 只给收信人, so its link says a password is needed). */
export async function prepareLetter(o: { rules: GiftRules; chainTip: () => Promise<number>; key: string; ciphertext: string; photo: string | null; fingerprint: string; openAt: number; now: number; recipient: string; locked?: boolean; derive?: Derive; style?: string | null }) {
  const r = o.rules;
  if (r.tip == null) throw new Error(noTip(r.network));
  await checkTip(r, o.chainTip);
  const height = r.tip + blocksUntil(o.openAt, o.now, r.block_seconds);
  const round = roundAtOrAfter(o.openAt);
  const { tlock, server, half, revealSecret, body } = await sealKey(r.network, height, round, o);
  const address = postageAddress(o.recipient, r.network) ?? "";
  const chain = { network: r.network, height, drand_round: round, tlock, address: address || null, ...(r.live ? { live: true } : {}) }; // live: only the demo reads it
  return {
    serverHalf: b64url.encode(server),
    half: b64url.encode(half),
    chain,
    line: letterLine(chain),
    draft: { network: r.network, esplora: r.esplora, address, sats: POSTAGE, revealSecret: hex.encode(revealSecret), body: b64url.encode(body), face: faceOf(r, height, o.style), ctype: CONTENT_TYPE,
      letter: { half: b64url.encode(half), ...(r.live ? { live: true as const } : {}) }, ...(o.locked ? { locked: true as const } : {}) } satisfies Omit<GiftDraft, "capsuleId">,
  };
}

/** What inscribing a letter costs, before anything is signed: the network fee for commit and reveal
 * at feeRate sats/vB (vbytes from lib/gift.ts inscriptionVbytes: the witness counts a quarter), and
 * how much of it the photo is. letterBytes is the letter's UTF-8 length, photoBytes the shrunk photo's
 * (0: none), face what it shows (faceOf; the fallback SVG is ~700 bytes of it, the delegate 35), and
 * feeOutput a paid letter's service-fee output in the commit (lib/gift.ts outputVbytes; 0: none);
 * locked (只给收信人) counts the password's header and tags (lib/capsule.ts LOCK_LETTER_BYTES). */
export function letterCost(letterBytes: number, photoBytes: number, feeRate: number, face: Face, feeOutput = 0, locked = false) {
  const vbytes = inscriptionVbytes(letterBytes, photoBytes, face, feeOutput, locked);
  const photoVbytes = photoBytes > 0 ? vbytes - inscriptionVbytes(letterBytes, 0, face, feeOutput, locked) : 0;
  return { vbytes, photoVbytes, fee: Math.ceil(vbytes * feeRate), photoFee: Math.ceil(photoVbytes * feeRate) };
}

/** The 时间锁's link: the page that shows it, with everything in the #fragment (never sent to a server). */
export const timelockLink = (origin: string, x: Timelock) => `${origin}/capsule/gift#g=${timelockCode(x).join("")}`; // the code (lib/giftcode.ts): a shorter link, a sparser QR

/** When a gift card says it unlocks (ms): the later of the letter's opening (its drand round, the day on
 * the envelope) and the gift block's estimate at ten minutes a block, so the card and the envelope name
 * the same day (Kevin 2026-11-10: the card said 11-17 under an envelope of 11-18). null once the block is
 * out, or before the tip is known. */
export function cardUnlockAt(x: { h: number; d: number }, tip: number | null | undefined, now = Date.now()): number | null {
  if (tip == null || x.h <= tip) return null;
  return Math.max(roundTime(x.d) * 1000, now + (x.h - tip) * 600_000);
}

/** Enforce the new-payment policy without stranding historical signed/broadcast payments.
 * This is a client guard, not proof of payment or server-side authorization.
 */
export function assertGiftFundingProtection(d: GiftDraft): void {
  if (!d.timelock || d.commitTx || d.commit) return;
  if (!d.locked || d.timelock.pw !== 1 || d.timelock.gk || (!d.timelock.ek && !d.recipientWallet)) {
    throw new Error(t("此未付款礼物缺少口令保护，请返回写信页设置口令后重新封存。"));
  }
}
