// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// 时间胶囊: the letter is encrypted here, in the browser, with AES-GCM under a random key. The API
// keeps the ciphertext and holds the key until the first block at or past the opening time
// (api/capsule.py); the sender gets the same key once, as the recipient's spare key, in the share
// link's #fragment, which browsers never send to a server.

import { t } from "./i18n/index.ts";

export const BLOCK_SECONDS = 600;
export const MAX_LETTER = 2000;
export const MAX_RECIPIENT = 64; // a label, or a Bitcoin address

/** The recipient as the envelope shows it, after 「致 」: a leading 「致」, 「写给」 or "To" typed into the field is
 * dropped, so the card never reads 「致 写给两年后的自己」 (Kevin's P1, 2026-11-10). 「给」 alone stays: it starts names. */
export function recipientName(s: string): string {
  return s.trim().replace(/^(?:致|写给|to\b)[\s:：,，]*/i, "").trim();
}
export const MAX_LINE = 80;
/** Blocks either side of a block that count as "前后一小时" among 同块人. */
export const HOUR_BLOCKS = 6;

export const TAGS = ["birth", "wedding", "farewell", "start", "other"] as const;
export type Tag = (typeof TAGS)[number];
// Keys for t(): "#tag" keeps them apart from the same words elsewhere ("其他" as a report reason).
export const TAG_NAMES: Record<Tag, string> = { birth: "出生#tag", wedding: "结婚#tag", farewell: "告别#tag", start: "开始#tag", other: "其他#tag" };

// ---- 场景模板: the moment a letter is for -------------------------------------------------------
// Picking one on the write page fills in what such a letter usually has: its 同块人 tag, when it
// opens (years on, or the next date of a holiday), the first words of the letter and who it is to.
// Only what is still empty is filled in, and anything can be changed after.

export type MomentOpen = { years: number } | { next: "christmas" | "spring" };
export type Moment = { key: string; name: string; tag: Tag; open: MomentOpen; to: string; start: string };
export const MOMENTS: Moment[] = [
  { key: "birthday", name: "生日", tag: "other", open: { years: 1 }, to: "明年今天的自己", start: "今天是我的生日。" },
  { key: "child", name: "给孩子", tag: "birth", open: { years: 18 }, to: "18 岁的你", start: "宝贝：今天你出生了。" },
  { key: "anniversary", name: "结婚纪念日", tag: "wedding", open: { years: 10 }, to: "十年后的我们", start: "今天是我们的纪念日。" },
  { key: "confession", name: "告白", tag: "other", open: { years: 1 }, to: "", start: "有句话，想了很久才敢写下来。" },
  { key: "first-day", name: "第一天上班", tag: "start", open: { years: 5 }, to: "五年后的自己", start: "今天是上班第一天。" },
  { key: "offer", name: "录取通知", tag: "start", open: { years: 4 }, to: "毕业那天的自己", start: "今天收到了录取通知。" },
  { key: "graduation", name: "毕业", tag: "start", open: { years: 5 }, to: "五年后的自己", start: "今天毕业了。" },
  { key: "spring", name: "春节红包", tag: "other", open: { next: "spring" }, to: "", start: "新年快乐！这是给你的红包。" },
  { key: "christmas", name: "圣诞节", tag: "other", open: { next: "christmas" }, to: "", start: "圣诞快乐！" },
  { key: "abroad", name: "远方的人", tag: "other", open: { years: 1 }, to: "", start: "隔着这么远，还是想写信给你。" },
  { key: "farewell", name: "告别", tag: "farewell", open: { years: 1 }, to: "", start: "还没来得及好好说再见。" },
];

// 春节 (Chinese New Year's day), by year; extend the table as the years go by.
const SPRING: Record<number, string> = { 2027: "02-06", 2028: "01-26", 2029: "02-13", 2030: "02-03", 2031: "01-23", 2032: "02-11", 2033: "01-31", 2034: "02-19", 2035: "02-08" };

/** The day (YYYY-MM-DD, UTC) a holiday moment opens: its next date at or after `after` (unix seconds). */
export function momentDay(next: "christmas" | "spring", after: number): string | null {
  const from = new Date(after * 1000).getUTCFullYear();
  for (let y = from; y < from + 3; y++) {
    const md = next === "christmas" ? "12-25" : SPRING[y];
    if (md && Date.parse(`${y}-${md}T00:00:00Z`) / 1000 >= after) return `${y}-${md}`;
  }
  return null;
}

// ---- 自动寄语: the line under 「致……」 on the envelope (Kevin 2026-11-09) -------------------------
// 「致……」 is the letter's title; under it the envelope carries one line in public. Left empty, it is
// written for them at sealing: the moment and the day it opens, 「第一天上班写下 · 2031 年 11 月 9 日开启」,
// or the day it was written, 「写于 2026 年 11 月 9 日 · 2031 年 11 月 9 日开启」. A 附言 they write
// takes its place. Only letters sealed from now on get one: a sealed letter's line is signed and on
// the chain, and is shown as it was.

/** "2031 年 11 月 9 日" / "November 9, 2031"; utc for an opening day (UTC midnight), else the writer's own day. */
export function lineDay(unix: number, en: boolean, utc = true): string {
  const d = new Date(unix * 1000);
  if (en) return d.toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", ...(utc ? { timeZone: "UTC" } : {}) });
  return utc ? `${d.getUTCFullYear()} 年 ${d.getUTCMonth() + 1} 月 ${d.getUTCDate()} 日` : `${d.getFullYear()} 年 ${d.getMonth() + 1} 月 ${d.getDate()} 日`;
}

/** The line written for them when they leave the 附言 empty. */
export function autoLine(moment: string | null | undefined, openAt: number | null, now: number, en: boolean): string {
  const m = MOMENTS.find((x) => x.key === moment);
  const day = openAt ? lineDay(openAt, en) : null;
  const from = lineDay(now, en, false);
  const s = m
    ? day ? t("{moment}写下 · {day}开启", { moment: t(m.name), day }) : t("{moment}写下", { moment: t(m.name) })
    : day ? t("写于 {from} · {day}开启", { from, day }) : t("写于 {from}", { from });
  return [...s].slice(0, MAX_LINE).join("");
}

// ---- tiers (api/capsule.py) ----------------------------------------------------------------
// With billing off every capsule is "open": free, no limits. With it on, "free" is one per wallet
// (text only, the default envelope, opening within a year) and "paid" (封存) is paid for (from the
// connected wallet on-chain, or over Lightning; lib/billing.ts) before it counts as sealed.
//
// 上链 (rules.onchain: billing on and a gift network set): every letter is inscribed on that test
// network, made and paid for in the browser and wallet (lib/giftseal.ts prepareLetter, GiftFund).
// "free" is then the 首封: one per wallet, no service fee (only the network fee), the default
// envelope, any time up to 100 years, and a photo or illustration (at most MAX_CHAIN_PHOTO_BYTES,
// inscribed with the letter; its network fee is the sender's, as on any letter: Kevin 2026-11-09).
// "paid" adds the service fee and unlocks the envelopes and 「信打开了」. The
// centralized 封存 is not offered then.

export type Tier = "open" | "free" | "paid" | "contest"; // contest: a 征文 entry (api/contest.py)
export type TierOption = { tier: "free" | "paid"; sats: number; available: boolean; onchain?: boolean };

/** The envelopes: paper and wax. classic is the free one; holly, crimson, starlight and snow are the Christmas ones,
 * offered in the app only while their window is open, then on both at a price (rules.styles,
 * app_only and envelope_sats; api/capsule.py LIMITED_STYLES). */
export const STYLES = ["classic", "midnight", "celadon", "dusk", "holly", "crimson", "starlight", "snow"] as const;
export type EnvelopeStyle = (typeof STYLES)[number];
export const DEFAULT_STYLE: EnvelopeStyle = "classic";
export const LIMITED_STYLES: readonly EnvelopeStyle[] = ["holly", "crimson", "starlight", "snow"];
export const STYLE_NAMES: Record<EnvelopeStyle, string> = { classic: "素笺朱漆", midnight: "夜航金漆", celadon: "青瓷墨绿", dusk: "暮色紫漆", holly: "冬青", crimson: "圣诞红", starlight: "星光", snow: "初雪" };
/** The styles a writer can pick now: those the server lists (less hidden: the website leaves out the
 * app-only ones), else the four that are always offered. */
export const offeredStyles = (listed?: readonly string[] | null, hidden: readonly string[] = []): EnvelopeStyle[] =>
  STYLES.filter((s) => (listed ? listed.includes(s) : !LIMITED_STYLES.includes(s)) && !hidden.includes(s));
/** The photo once shrunk in the browser, before it is encrypted. */
export const MAX_PHOTO_BYTES = 300_000;
export const PHOTO_SIDE = 1600;
/** An inscribed photo, every byte paid for in network fees: 100 KB at most (api/capsule.py
 * MAX_CHAIN_PHOTO); by default aimed at ~20 KB and 640 px. */
export const MAX_CHAIN_PHOTO_BYTES = 100_000;
export const CHAIN_PHOTO_TARGET = 20_000;
export const CHAIN_PHOTO_SIDE = 640;
/** 照片画质 when inscribed: 标准 by default, or sharper at a higher fee, the writer's choice. */
export const PHOTO_QUALITIES = ["standard", "clear", "hd"] as const;
export type PhotoQuality = (typeof PHOTO_QUALITIES)[number];
// [most bytes, longest side, aimed-at bytes]
export const PHOTO_QUALITY: Record<PhotoQuality, [number, number, number]> = {
  standard: [50_000, CHAIN_PHOTO_SIDE, CHAIN_PHOTO_TARGET],
  clear: [50_000, 1024, 50_000],
  hd: [MAX_CHAIN_PHOTO_BYTES, 1600, MAX_CHAIN_PHOTO_BYTES],
};

/** The options on the write page, in order: 免费体验 while the wallet still has it (or before
 * anyone signs in), then 封存 at its price. None with billing off. With
 * onchain: the 首封 while the wallet has it, then the paid letter; both inscribed. */
export function tierOptions(billing: boolean, freeLeft: boolean | null, paidSats: number, onchain = false): TierOption[] {
  if (!billing) return [];
  if (onchain)
    return [
      ...(freeLeft !== false ? [{ tier: "free" as const, sats: 0, available: true, onchain: true }] : []),
      { tier: "paid", sats: paidSats, available: paidSats > 0, onchain: true },
    ];
  return [
    ...(freeLeft !== false ? [{ tier: "free" as const, sats: 0, available: true }] : []),
    { tier: "paid", sats: paidSats, available: paidSats > 0 },
  ];
}

/** The tier to start on: the free one while it is offered, else 封存; "open" with billing off. */
export function defaultTier(options: TierOption[]): Tier {
  if (!options.length) return "open";
  return options.some((o) => o.tier === "free") ? "free" : "paid";
}

/** What a capsule of this tier may carry: a photo, an envelope style, any time up to 100 years, and
 * 「信打开了」. An inscribed 首封 (onchain) may wait as long as any, and carry a photo. */
export function tierAllows(tier: Tier, onchain = false): { photo: boolean; style: boolean; anyTime: boolean; told: boolean } {
  const all = tier !== "free";
  return { photo: all || onchain, style: all, anyTime: all || onchain, told: all };
}

/** Whether openAt is too far off for the free tier: more than freeDays after now (unix seconds).
 * Never for an inscribed 首封 (onchain). */
export function pastFreeLimit(tier: Tier, openAt: number, now: number, freeDays: number, onchain = false): boolean {
  return tier === "free" && !onchain && openAt > now + freeDays * 86400;
}

/** One line of 最后确认 on the 封存 step, in sats: the network fee and the photo's part of it, the
 * service fee (or the 首封 having none), the gift, the total. The 546 sats the letter rides on are no
 * line of their own: they aren't spent (postageNote, under the total). */
export type ConfirmRow =
  | { kind: "network" | "photo" | "service" | "envelope" | "gift" | "total"; sats: number }
  | { kind: "free" }
  | { kind: "contest" }
  | { kind: "waived"; list: number } // 上线初期免服务费: the fee's list price, struck through to 0
  | { kind: "envelopeWaived"; list: number } // ... and a priced envelope's, on its own line, struck through the same way
  | { kind: "notifyWaived"; list: number }; // 打开提醒 picked while it's free: its list price, struck through

/** 最后确认's cost lines, in order, from what the review step already worked out: cost is the
 * inscribed letter's (the page's costOf; null when the letter is kept at unimap and only its service
 * fee is known). The total is the review step's: the fees, without the gift, which the wallet locks
 * up for the recipient rather than spends. */
export function confirmRows(o: {
  cost: { main: { fee: number; photoFee: number }; post: number; total: number } | null;
  serviceSats: number;
  free: boolean; // the wallet's 首封: no service fee
  contest?: boolean; // a 征文 entry: no service fee either, and the 首封 kept
  giftSats: number | null;
  envelopeSats?: number; // a priced envelope's part of serviceSats, shown on its own line
  waivedListSats?: number; // 上线初期免服务费 (rules.service_list_sats, plus a priced envelope's): what the waived fee would have been; 0: none waived
  notifyListSats?: number; // 打开提醒 picked while it's free: its list price (the 确认 step's line); 0: no line
}): ConfirmRow[] {
  const rows: ConfirmRow[] = [];
  if (o.cost) {
    rows.push({ kind: "network", sats: o.cost.main.fee });
    if (o.cost.main.photoFee > 0) rows.push({ kind: "photo", sats: o.cost.main.photoFee });
  }
  const envelope = o.serviceSats > 0 ? Math.min(o.envelopeSats ?? 0, o.serviceSats) : 0;
  if (o.serviceSats - envelope > 0) rows.push({ kind: "service", sats: o.serviceSats - envelope });
  if (envelope > 0) rows.push({ kind: "envelope", sats: envelope });
  else if (o.serviceSats === 0 && (o.waivedListSats ?? 0) > 0) {
    // The envelope waived with the rest, on a line of its own, so it shows it is priced and only free for now.
    const env = Math.min(o.envelopeSats ?? 0, o.waivedListSats!);
    rows.push({ kind: "waived", list: o.waivedListSats! - env });
    if (env > 0) rows.push({ kind: "envelopeWaived", list: env });
  }
  else if (o.contest) rows.push({ kind: "contest" });
  else if (o.free) rows.push({ kind: "free" });
  if ((o.notifyListSats ?? 0) > 0) rows.push({ kind: "notifyWaived", list: o.notifyListSats! });
  if (o.giftSats != null && o.giftSats > 0) rows.push({ kind: "gift", sats: o.giftSats });
  // What leaves the wallet for good: the fees, and the gift sent in the same payment. Not the postage,
  // which stays with the letter, the sender's or the recipient's (Kevin 2026-11-09).
  rows.push({ kind: "total", sats: spent(o.cost, o.serviceSats, o.giftSats) });
  return rows;
}

/** 合计: what a letter costs for good, the fees and the gift; the postage (cost.post) isn't spent. */
export const spent = (cost: { post: number; total: number } | null, serviceSats: number, giftSats: number | null) =>
  cost ? cost.total - cost.post + (giftSats ?? 0) : serviceSats;

/** The line under 合计 on the web's and the app's bill alike: the 546 sats an inscribed letter rides
 * on aren't a cost, they stay with it (in the sender's wallet, or the recipient's), and the wallet's
 * own confirmation shows them in what it sends, so its total is this much more than 合计. */
export function postageNote(postage: "them" | "you", post: number, wallet: number, btcUsd?: number | null): string {
  const n = satsAbout(post, btcUsd);
  return `${postage === "them" ? t("另有 {n}随信封转给收信人：比特币要求的最低金额，信封铭文附在上面。", { n }) : t("另有 {n}随信封留在你的钱包中：比特币要求的最低金额，信封铭文附在上面，仍归你所有。", { n })} ${t("钱包确认时显示的金额会包含这 {n}，共 {all}。", { n, all: satsAbout(wallet, btcUsd) })}`;
}

/** Width and height scaled down (never up) so the longer side is at most side. */
export function fitWithin(w: number, h: number, side: number): [number, number] {
  const k = Math.min(1, side / Math.max(w, h, 1));
  return [Math.max(1, Math.round(w * k)), Math.max(1, Math.round(h * k))];
}

/** "286 KB" */
export function kb(bytes: number): string {
  return `${Math.max(1, Math.round(bytes / 1000))} KB`;
}

/** Shrink an image in the browser to a JPEG of at most maxBytes: lower quality first, then size.
 * With target (an inscribed photo), a WebP where the browser can make one (else a JPEG), as small as
 * target if it gets there, else the first try that fits in maxBytes. */
export async function compressImage(file: Blob, maxBytes = MAX_PHOTO_BYTES, side = PHOTO_SIDE, target?: number): Promise<Uint8Array> {
  const bitmap = await createImageBitmap(file);
  const type = target ? "image/webp" : "image/jpeg";
  let fits: Blob | null = null;
  try {
    for (let s = side; s >= 320; s = Math.round(s * 0.75)) {
      const [w, h] = fitWithin(bitmap.width, bitmap.height, s);
      const canvas = document.createElement("canvas");
      canvas.width = w;
      canvas.height = h;
      canvas.getContext("2d")!.drawImage(bitmap, 0, 0, w, h);
      for (const q of target ? [0.8, 0.68, 0.56, 0.44] : [0.85, 0.72, 0.6, 0.48]) {
        let blob = await new Promise<Blob | null>((done) => canvas.toBlob(done, type, q));
        if (blob && blob.type !== type) blob = await new Promise<Blob | null>((done) => canvas.toBlob(done, "image/jpeg", q)); // no WebP here
        if (!blob || blob.size > maxBytes) continue;
        if (!target || blob.size <= target) return new Uint8Array(await blob.arrayBuffer());
        fits ??= blob;
      }
    }
  } finally {
    bitmap.close();
  }
  if (fits) return new Uint8Array(await fits.arrayBuffer());
  throw new Error(t("无法将照片压缩至 {size} 以内，请更换照片。", { size: kb(maxBytes) }));
}

/** The image type of a photo's bytes (WebP or JPEG), for showing it. */
export function imageType(bytes: Uint8Array): string {
  const tag = (i: number, s: string) => s.split("").every((c, j) => bytes[i + j] === c.charCodeAt(0));
  return bytes.length > 12 && tag(0, "RIFF") && tag(8, "WEBP") ? "image/webp" : "image/jpeg";
}

/** "$1.20" for sats at btcUsd dollars a bitcoin; "$0.004" below a cent shows as "<$0.01". */
export function usd(sats: number, btcUsd: number): string {
  const d = (sats * btcUsd) / 1e8;
  if (d > 0 && d < 0.01) return "<$0.01";
  return `$${d.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

/** A rough dollar figure for a picker: whole dollars from $10 up ("$35", "$1,234"), cents below. */
export function aboutUsd(sats: number, btcUsd: number): string {
  const d = (sats * btcUsd) / 1e8;
  return d >= 10 ? `$${Math.round(d).toLocaleString("en-US")}` : usd(sats, btcUsd);
}

/** A price as people read it (Kevin 2026-11-09, 「1,500 聪」 alone meant nothing to a first-time user):
 * 「约 $1.14 · 1,500 聪」, dollars first. Without a rate only the sats, never a stale or $0 figure. */
export function satsUsd(n: number, btcUsd?: number | null): string {
  const s = t("{n} 聪", { n: n.toLocaleString("en-US") });
  return btcUsd ? `${t("约 {usd}", { usd: usd(n, btcUsd) })} · ${s}` : s;
}

/** The same inside a sentence: 「546 聪（约 $0.41）」. */
export function satsAbout(n: number, btcUsd?: number | null): string {
  const s = n.toLocaleString("en-US");
  return btcUsd ? t("{n} 聪（约 {usd}）", { n: s, usd: usd(n, btcUsd) }) : t("{n} 聪", { n: s });
}

/** Unix seconds as the API writes them in the signed text: 2044-10-15T00:00:00Z. */
export function isoZ(unix: number): string {
  return new Date(unix * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** The exact text the wallet signs to seal a capsule; a 礼物 or an inscribed letter adds its line
 * (lib/gift.ts giftLine, letterLine) before the time. Must match capsule_message in api/capsule.py. */
export function capsuleMessage(recipient: string, openAt: number, fingerprint: string, line: string | null, tag: Tag | null, signedAt: number, giftLine?: string | null): string {
  return [
    "unimap time capsule",
    `to: ${recipient}`,
    `open-at: ${isoZ(openAt)}`,
    `sha256: ${fingerprint}`,
    `public: ${line || "none"}`,
    `tag: ${tag || "none"}`,
    ...(giftLine ? [giftLine] : []),
    `time: ${signedAt}`,
  ].join("\n");
}

/** Blocks still to come before openAt (unix seconds), at blockSeconds a block; at least 1. */
export function blocksUntil(openAt: number, now: number, blockSeconds = BLOCK_SECONDS): number {
  return Math.max(1, Math.ceil((openAt - now) / blockSeconds));
}

/** Roughly the block that opens a capsule: the tip plus the blocks still to come. */
export function openHeightEstimate(tip: number, openAt: number, now: number, blockSeconds = BLOCK_SECONDS): number {
  return tip + blocksUntil(openAt, now, blockSeconds);
}

/** "大约 18 年" for so many blocks. */
export function spanText(blocks: number, blockSeconds = BLOCK_SECONDS): string {
  const s = blocks * blockSeconds;
  if (s >= 365.25 * 86400) return t("大约 {n} 年", { n: Math.round(s / (365.25 * 86400)) });
  if (s >= 2 * 86400) return t("大约 {n} 天", { n: Math.round(s / 86400) });
  if (s >= 3600) return t("大约 {n} 小时", { n: Math.round(s / 3600) });
  return t("大约 {n} 分钟", { n: Math.max(1, Math.round(s / 60)) });
}

/** How many of n bars to fill: the share of the wait already behind, at least one. */
export function barsDone(sealedHeight: number, tip: number, blocksLeft: number, n = 18): number {
  const total = tip - sealedHeight + blocksLeft;
  return total <= 0 ? n : Math.min(n, Math.max(1, Math.round(((tip - sealedHeight) / total) * n)));
}

/** 7f3a91c2…e04b */
export function shortHash(hex: string): string {
  return hex.length > 14 ? `${hex.slice(0, 8)}…${hex.slice(-4)}` : hex;
}

/** The spare key in a share link's fragment: #k=<key>. */
export function keyFromHash(hash: string): string | null {
  const m = hash.replace(/^#/, "").match(/(?:^|&)k=([A-Za-z0-9_-]{43})(?:&|$)/);
  return m ? m[1] : null;
}

/** Whether a share link's fragment says the letter needs a password too (#…&p=1, 只给收信人). */
export const lockFromHash = (hash: string) => /(?:^|[#&])p=1(?:&|$)/.test(hash);

/** Where the letter is on chain, carried in a share link's fragment (#…&i=<inscription id>; Kevin 2026-11-09):
 * with it a recipient finds the inscription without Satsworld, if it is ever gone. */
export function inscriptionFromHash(hash: string): string | null {
  const m = hash.replace(/^#/, "").match(/(?:^|&)i=([0-9a-f]{64}i\d+)(?:&|$)/);
  return m ? m[1] : null;
}

/** link with its inscription id added to the fragment (replacing one already there); link as it is without one. */
export function withInscription(link: string, inscription: string | null | undefined): string {
  if (!inscription) return link;
  const [base, frag = ""] = link.split("#", 2);
  const rest = frag.split("&").filter((p) => p && !p.startsWith("i="));
  return `${base}#${[...rest, `i=${inscription}`].join("&")}`;
}

/** An inscribed letter's half of the key in a share link's fragment: #r=<half> (the other is unimap's). */
export function halfFromHash(hash: string): string | null {
  const m = hash.replace(/^#/, "").match(/(?:^|&)r=([A-Za-z0-9_-]{43})(?:&|$)/);
  return m ? m[1] : null;
}

/** The next time month and day of `day` (YYYY-MM-DD) come round, at least `after` (unix seconds), as YYYY-MM-DD. */
export function nextAnniversary(day: string, after: number): string | null {
  const m = day.match(/^\d{4}-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const from = new Date(after * 1000);
  for (let y = from.getUTCFullYear(); y < from.getUTCFullYear() + 9; y++) {
    const d = new Date(Date.UTC(y, +m[1] - 1, +m[2]));
    if (d.getUTCMonth() === +m[1] - 1 && d.getTime() / 1000 >= after) return d.toISOString().slice(0, 10);
  }
  return null;
}

// ---- crypto -----------------------------------------------------------------------------

const toB64 = (bytes: Uint8Array) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};
const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toB64url = (bytes: Uint8Array) => toB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64url = (s: string) => fromB64(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));

/** The browser's WebCrypto, which it only offers on https or localhost; on plain http (a bare IP)
 * it is missing, so say that instead of failing on `undefined.importKey`. */
function subtle(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) throw new Error(t("请通过 HTTPS 安全链接访问本页，以使用浏览器加密功能。"));
  return globalThis.crypto.subtle;
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await subtle().digest("SHA-256", bytes as BufferSource));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sealBytes(key: CryptoKey, plain: Uint8Array): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv }, key, plain as BufferSource));
  return concat(iv, sealed);
}

const concat = (a: Uint8Array, b: Uint8Array) => {
  const all = new Uint8Array(a.length + b.length);
  all.set(a);
  all.set(b, a.length);
  return all;
};

// ---- 只给收信人: a password on top -------------------------------------------------------
// Off, a letter is public once it opens: unimap gives out its key, and an inscribed letter's key is
// drand's to publish. On, the letter (and its photo) is first encrypted under a key derived from a
// password the sender chooses (PBKDF2-SHA256, then AES-GCM), and that goes through the letter's own
// encryption unchanged: the fingerprint is the same hash of the same kind of ciphertext, and unimap
// never sees the password. Inside the letter's encryption, the locked letter is
//   ff 01 <iterations / 1000: 2 bytes> <salt: 16> <iv: 12> <AES-GCM of the text, with its 16-byte tag>
// (0xff is never a byte of UTF-8, so no plain letter starts with it; the first 20 bytes are the
// GCM's additional data), and the locked photo <iv: 12> <AES-GCM of the image> under the same key.

const LOCK_MAGIC = 0xff;
export const LOCK_VERSION = 1;
export const LOCK_ITERATIONS = 600_000;
const MAX_ITERATIONS = 5_000_000; // a header asking for more is refused rather than left to spin
/** The shortest password a letter is locked with, a 汉字 (any non-ASCII character) counting as two
 * (passwordLength). Only for locking: a letter or card locked under a shorter one opens as before. */
export const MIN_PASSWORD = 10;
/** What the password adds inside the letter's encryption: its header (1 + 1 + 2 + 16 + 12) and tag. */
export const LOCK_LETTER_BYTES = 32 + 16;
/** And inside the photo's: its iv and tag. */
export const LOCK_PHOTO_BYTES = 12 + 16;

/** A password-locked letter, opened as far as the letter's key goes: the password's parameters and
 * what they still have to open. */
export type Locked = { version: number; iterations: number; salt: Uint8Array; head: Uint8Array; iv: Uint8Array; letter: Uint8Array; photo: Uint8Array | null };

/** The password's length, a 汉字 (any non-ASCII character, an emoji too) counting as two: it is
 * worth about two letters to someone guessing. */
export const passwordLength = (pw: string) => [...pw.normalize("NFC")].reduce((n, c) => n + (c > "\x7f" ? 2 : 1), 0);

/** Why a password won't do for locking a letter, or null: too short (under MIN_PASSWORD), or too
 * simple to stand an offline guess, since a 时间锁 card that leaks checks guesses on its own: only
 * digits (a date, a phone number), with or without date punctuation, or a few characters repeated. */
export function passwordProblem(pw: string): "short" | "simple" | null {
  if (passwordLength(pw) < MIN_PASSWORD) return "short";
  if (/^[\d\s./:-]+$/.test(pw) || new Set(pw).size <= 3 || /^(.{1,4})\1+$/su.test(pw)) return "simple";
  return null;
}

/** A rough strength for the hint under the password: too short (under MIN_PASSWORD), weak (passwordProblem refuses those), fair, strong. */
export function passwordStrength(pw: string): "short" | "weak" | "fair" | "strong" {
  const problem = passwordProblem(pw);
  if (problem) return problem === "short" ? "short" : "weak";
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^\x00-\x7f]/, /[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/].filter((r) => r.test(pw)).length;
  const long = passwordLength(pw);
  const points = (long >= 12 ? 1 : 0) + (long >= 16 ? 1 : 0) + (kinds >= 2 ? 1 : 0) + (kinds >= 3 ? 1 : 0);
  return points >= 3 ? "strong" : points >= 1 ? "fair" : "weak";
}

async function passwordKey(password: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await subtle().importKey("raw", new TextEncoder().encode(password.normalize("NFC")) as BufferSource, "PBKDF2", false, ["deriveKey"]);
  return subtle().deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

/** The letter's text (and photo) locked under password, as they go inside the letter's encryption. */
export async function lockWithPassword(text: string, photo: Uint8Array | null | undefined, password: string, iterations = LOCK_ITERATIONS) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const k = iterations / 1000;
  const head = new Uint8Array([LOCK_MAGIC, LOCK_VERSION, k >> 8, k & 0xff, ...salt]);
  const key = await passwordKey(password, salt, iterations);
  const sealed = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: head }, key, new TextEncoder().encode(text) as BufferSource));
  return { letter: concat(concat(head, iv), sealed), photo: photo ? await sealBytes(key, photo) : null };
}

/** A password-locked letter's parameters from what its key opened, or null for a plain letter. */
export function lockedOf(inner: Uint8Array, photo: Uint8Array | null): Locked | null {
  if (inner[0] !== LOCK_MAGIC) return null;
  if (inner[1] !== LOCK_VERSION) throw new Error(t("这封信用了更新的口令格式，刷新页面再试。"));
  const iterations = ((inner[2] << 8) | inner[3]) * 1000;
  if (inner.length < LOCK_LETTER_BYTES || iterations < 1000 || iterations > MAX_ITERATIONS) throw new Error(t("书信的口令信息损坏，无法开启。请检查收信链接是否完整。"));
  return { version: inner[1], iterations, head: inner.slice(0, 20), salt: inner.slice(4, 20), iv: inner.slice(20, 32), letter: inner.slice(32), photo };
}

/** The forms a password may have been typed in: as given, with full-width characters as plain ones
 * (NFKC: a Chinese keyboard's ＡＢＣ１２３ as ABC123), and with plain ones as full-width, the other way
 * round. A password sealed under one keyboard state and typed under another still opens (Kevin
 * 2026-11-05: the right password was turned down); each is tried in turn, only after the first fails. */
export function passwordForms(password: string): string[] {
  const wide = password.replace(/[\x21-\x7e]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0)).replace(/ /g, "\u3000");
  return [...new Set([password, password.normalize("NFKC"), wide].map((p) => p.normalize("NFC")))];
}

/** Thrown by unlockLetter when the password doesn't open the letter. */
export class WrongPassword extends Error {}

/** The text and photo of a password-locked letter; throws WrongPassword for a wrong password. */
export async function unlockLetter(l: Locked, password: string): Promise<{ text: string; photo: Uint8Array | null }> {
  for (const form of passwordForms(password)) {
    const key = await passwordKey(form, l.salt, l.iterations);
    let text: string;
    try {
      text = new TextDecoder().decode(await subtle().decrypt({ name: "AES-GCM", iv: l.iv as BufferSource, additionalData: l.head as BufferSource }, key, l.letter as BufferSource));
    } catch {
      continue;
    }
    const photo = l.photo ? new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: l.photo.slice(0, 12) }, key, l.photo.slice(12))) : null;
    return { text, photo };
  }
  throw new WrongPassword("wrong password");
}

// The 礼物钥匙 under the same password (只给收信人 with a gift): the gift's bearer key rides in the
// 时间锁 link, so with a password on, it goes in locked too, with its own salt and iv:
//   01 <iterations / 1000: 2 bytes> <salt: 16> <iv: 12> <AES-GCM of the 32-byte key, with its 16-byte tag>
// 79 bytes; the GCM's additional data is the first 19 bytes and then `bound` (the gift leaf's x-only
// key, so a locked key can't be moved onto another card).
export const SECRET_LOCK_BYTES = 1 + 2 + 16 + 12 + 32 + 16;

/** A 32-byte secret locked under password (lib/gift.ts lockGiftKey). */
export async function lockSecret(secret: Uint8Array, password: string, bound: Uint8Array, iterations = LOCK_ITERATIONS): Promise<Uint8Array> {
  if (secret.length !== 32) throw new Error("a 32-byte secret");
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const k = iterations / 1000;
  const head = new Uint8Array([1, k >> 8, k & 0xff, ...salt]);
  const key = await passwordKey(password, salt, iterations);
  const sealed = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: concat(head, bound) as BufferSource }, key, secret as BufferSource));
  return concat(concat(head, iv), sealed);
}

/** lockSecret undone; throws WrongPassword for a wrong password (or a key moved onto another card). */
export async function unlockSecret(locked: Uint8Array, password: string, bound: Uint8Array): Promise<Uint8Array> {
  if (locked.length !== SECRET_LOCK_BYTES) throw new Error(t("礼物卡中的密钥信息损坏，请检查礼物卡是否完整。"));
  if (locked[0] !== 1) throw new Error(t("这张礼物卡用了更新的口令格式，刷新页面再试。"));
  const iterations = ((locked[1] << 8) | locked[2]) * 1000;
  if (iterations < 1000 || iterations > MAX_ITERATIONS) throw new Error(t("礼物卡中的密钥信息损坏，请检查礼物卡是否完整。"));
  const head = locked.slice(0, 19), iv = locked.slice(19, 31);
  for (const form of passwordForms(password)) {
    const key = await passwordKey(form, locked.slice(3, 19), iterations);
    try {
      return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: iv as BufferSource, additionalData: concat(head, bound) as BufferSource }, key, locked.slice(31) as BufferSource));
    } catch {}
  }
  throw new WrongPassword("wrong password");
}

/** Encrypt a letter, and a photo if given, under one random key, each with its own iv: base64 of
 * iv || ciphertext for each, the key as base64url, and the sha256 of the letter's bytes followed by
 * the photo's (the letter's alone with no photo). That fingerprint is what the wallet signs. With a
 * password (只给收信人), what goes in is lockWithPassword's: the text and photo locked first. */
export async function encryptLetter(text: string, photo?: Uint8Array | null, password?: string | null): Promise<{ ciphertext: string; photo: string | null; key: string; fingerprint: string }> {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const key = await subtle().importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
  const inner = password ? await lockWithPassword(text, photo, password) : { letter: new TextEncoder().encode(text), photo: photo ?? null };
  const letter = await sealBytes(key, inner.letter);
  const image = inner.photo ? await sealBytes(key, inner.photo) : null;
  return { ciphertext: toB64(letter), photo: image ? toB64(image) : null, key: toB64url(raw), fingerprint: await sha256Hex(image ? concat(letter, image) : letter) };
}

async function openBytes(sealed: string, key: string): Promise<Uint8Array> {
  const all = fromB64(sealed);
  const k = await subtle().importKey("raw", fromB64url(key) as BufferSource, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: all.slice(0, 12) }, k, all.slice(12)));
}

/** The letter back from encryptLetter's ciphertext and key; throws if the key is wrong. */
export async function decryptLetter(ciphertext: string, key: string): Promise<string> {
  return new TextDecoder().decode(await openBytes(ciphertext, key));
}

/** The photo's bytes (a JPEG) back from encryptLetter's photo and key; throws if the key is wrong. */
export function decryptPhoto(photo: string, key: string): Promise<Uint8Array> {
  return openBytes(photo, key);
}

/** A letter opened with its key: the text and photo, or, when it is password-locked (只给收信人),
 * what the password still has to open (unlockLetter). Throws if the key is wrong. */
export async function openLetter(ciphertext: string, key: string, photo: string | null): Promise<{ text: string; photo: Uint8Array | null } | { locked: Locked }> {
  const inner = await openBytes(ciphertext, key);
  const image = photo ? await openBytes(photo, key) : null;
  const locked = lockedOf(inner, image);
  return locked ? { locked } : { text: new TextDecoder().decode(inner), photo: image };
}

/** Whether the ciphertext (and the photo, if any) still hash to the fingerprint the sender signed. */
export async function fingerprintOk(ciphertext: string, fingerprint: string, photo?: string | null): Promise<boolean> {
  const letter = fromB64(ciphertext);
  return (await sha256Hex(photo ? concat(letter, fromB64(photo)) : letter)) === fingerprint;
}
