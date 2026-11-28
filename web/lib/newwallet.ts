// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// 我还没有钱包: a new wallet made in the browser on the 时间锁 page, so a recipient without one can
// claim a gift straight to it. A standard 12-word recovery phrase (BIP-39, English, no passphrase),
// and its first BIP-86 Taproot address on the test networks, m/86'/1'/0'/0/0 (coin type 1, as BIP-86
// says for testnet): the same phrase imported into Xverse (on Testnet or Signet) or UniSat (custom
// path m/86'/1'/0'/0) shows the same address. Nothing here is sent anywhere or kept: the page holds
// the words in memory until it is closed.
//
// Built on @scure/bip39 and @scure/bip32 (audited, same author as @scure/btc-signer).
// lib/newwallet.test.ts checks it against the BIPs' own test vectors.

import { HDKey } from "@scure/bip32";
import { entropyToMnemonic, mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import * as btc from "@scure/btc-signer";

/** BIP-86's first receive address on the test networks. */
export const TEST_PATH = "m/86'/1'/0'/0/0";
/** The account path to type into a wallet that asks for one (UniSat's custom HD path). Not the one a
 * wallet made here uses any more: that is MAIN_PATH on every network, as the app's (newWallet). */
export const TEST_ACCOUNT_PATH = "m/86'/1'/0'/0";
/** BIP-86's first receive address on mainnet (coin type 0), for a gift on mainnet, and its account path:
 * UniSat's and Xverse's default Taproot account, so the phrase imports without a custom path. */
export const MAIN_PATH = "m/86'/0'/0'/0/0";
export const MAIN_ACCOUNT_PATH = "m/86'/0'/0'/0";

/** 12 words (or more, for 20 to 32 bytes) from entropy. */
export function mnemonicFromEntropy(entropy: Uint8Array): string[] {
  if (entropy.length < 16 || entropy.length > 32 || entropy.length % 4) throw new Error("entropy is 16 to 32 bytes, a multiple of 4");
  return entropyToMnemonic(entropy, wordlist).split(" ");
}

/** Whether words are a phrase BIP-39 accepts: known words and a right checksum. */
export const validMnemonic = (words: string[]): boolean => validateMnemonic(words.join(" "), wordlist);

/** Up to n words of BIP-39's list that start with prefix (lower case): the restore screen's own
 * suggestions, made on the device, so the keyboard's (which learn and sync) can stay off. */
export function wordHints(prefix: string, n = 4): string[] {
  const p = prefix.trim().toLowerCase();
  if (!p) return [];
  const out: string[] = [];
  for (const w of wordlist) if (w.startsWith(p) && out.push(w) >= n) break;
  return out;
}

/** Whether a word is in BIP-39's English list. */
export const knownWord = (w: string): boolean => wordlist.includes(w.toLowerCase());

/** BIP-39's seed (PBKDF2-HMAC-SHA512, 2048 rounds, 64 bytes). */
export const mnemonicToSeed = (words: string[], passphrase = ""): Uint8Array => mnemonicToSeedSync(words.join(" "), passphrase);

/** BIP-32: the private key at path ("m/86'/1'/0'/0/0") from a seed. */
export function derivePrivate(seed: Uint8Array, path: string): Uint8Array {
  const key = HDKey.fromMasterSeed(seed).derive(path).privateKey;
  if (!key) throw new Error("no private key at " + path);
  return key;
}

/** The BIP-86 Taproot address of a phrase at path: the key's x-only point, tweaked with no scripts. */
export function taprootAddress(words: string[], path = TEST_PATH, network: typeof btc.NETWORK = btc.TEST_NETWORK): string {
  const pub = secp256k1.getPublicKey(derivePrivate(mnemonicToSeed(words), path), true).slice(1);
  return btc.p2tr(pub, undefined, network).address!;
}

/** A new wallet: 12 words from 16 random bytes, made like the Manent app's (mobile/src/keys.ts), so the
 * same words restored there are the same wallet and the same Satsworld account (2026-11-06): one key at
 * MAIN_PATH; `account` is its mainnet address (the one an account signs in with) and `address` the gift's,
 * the same key with the test prefix on a test network. `secret` signs this browser in, then is dropped. */
export function newWallet(
  entropy: Uint8Array = crypto.getRandomValues(new Uint8Array(16)),
  mainnet = false,
): { words: string[]; address: string; account: string; secret: Uint8Array; xonly: Uint8Array } {
  const words = mnemonicFromEntropy(entropy);
  const secret = derivePrivate(mnemonicToSeed(words), MAIN_PATH);
  const xonly = secp256k1.getPublicKey(secret, true).slice(1);
  const account = btc.p2tr(xonly, undefined, btc.NETWORK).address!;
  return { words, account, secret, xonly, address: mainnet ? account : btc.p2tr(xonly, undefined, btc.TEST_NETWORK).address! };
}

/** n different word positions (0-based) to ask back, picked at random. */
export function pickPositions(n = 2, of = 12): number[] {
  const out: number[] = [];
  const r = new Uint32Array(1);
  while (out.length < n) {
    crypto.getRandomValues(r);
    const p = r[0] % of;
    if (!out.includes(p)) out.push(p);
  }
  return out.sort((a, b) => a - b);
}

/** For each asked position, its word among three others of the same twelve, shuffled: the backup check
 * is picked, not typed (2026-11-06, a page with boxes for seed words is what Google Safe Browsing flags),
 * and the choices tell nothing the words shown a step before didn't. */
export function choicesFor(words: string[], ask: number[]): string[][] {
  const shuffle = <T>(xs: T[]) => {
    const a = [...xs];
    for (let i = a.length - 1; i > 0; i--) {
      const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  };
  return ask.map((p) => shuffle([words[p], ...shuffle([...new Set(words.filter((w) => w !== words[p]))]).slice(0, 3)]));
}

/** Whether the words typed back are the phrase's at those positions (case and spaces aside). */
export const wordsMatch = (words: string[], positions: number[], typed: string[]) =>
  positions.every((p, i) => (typed[i] ?? "").trim().toLowerCase() === words[p]);
