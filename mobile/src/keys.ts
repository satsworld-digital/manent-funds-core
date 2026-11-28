// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The 时间胶囊钱包: one key, kept on the phone (./wallet.ts stores it), from a standard 12-word
// recovery phrase (BIP-39, English, no passphrase) at BIP-86's first mainnet Taproot address,
// m/86'/0'/0'/0/0, so the same words restore it here or in any Taproot wallet.
//
// While gifts and inscribed letters run on a test network (api/gift.py), the same key pays there:
// its address on that network is the same output key with the test prefix (tb1p…), which is what
// lets an inscribed letter go without a separate signature (web/lib/gift.ts sameScript), and the
// mainnet address the app signs in with (bc1p…) is the one the wallet keeps after launch.
//
// Plain functions, no React Native, so they run under node --test as well (keys.test.ts).

import { schnorr } from "@noble/curves/secp256k1.js";
import { base64, hex } from "@scure/base";
import * as btc from "@scure/btc-signer";

import { walletSeed } from "./walletseed.ts";

import { derivePrivate, mnemonicToSeed } from "../../web/lib/newwallet.ts";

export const PATH = "m/86'/0'/0'/0/0";

export type Keys = { secret: Uint8Array; xonly: Uint8Array; address: string; testAddress: string };

/** The wallet's address on the gift network: its mainnet address (bc1p) when the server's gift network is
 * mainnet, else the same key's test-network address (tb1p), where letters are paid until then. */
export const addressOn = (k: { address: string; testAddress: string }, network: string | null | undefined) => (network === "mainnet" ? k.address : k.testAddress);

const keysFrom = (secret: Uint8Array): Keys => {
  const xonly = schnorr.getPublicKey(secret);
  return { secret, xonly, address: btc.p2tr(xonly, undefined, btc.NETWORK).address!, testAddress: btc.p2tr(xonly, undefined, btc.TEST_NETWORK).address! };
};

export const keysFromWords = (words: string[]): Keys => keysFrom(derivePrivate(mnemonicToSeed(words), PATH));

/** The same keys without holding up the screen: the seed's 2048 rounds of PBKDF2 take seconds on a
 * phone, and the async version lets a spinner turn while they run. */
export const keysFromWordsAsync = async (words: string[]): Promise<Keys> => keysFrom(derivePrivate(await walletSeed(words), PATH));

// ---- BIP-322 simple signature (web/lib/bip322.ts: the website signs in a wallet made there with it too) ----
// Login message signing is outside this funds-verification package.

// ---- PSBTs: the commit of a letter's inscription (web/lib/gift.ts commitPsbt) ----------------

/** Signs the inputs of psbt (base64) that spend from this key's Taproot address, and returns it. */
export function signPsbt(keys: Pick<Keys, "secret">, psbtBase64: string, inputs: number[]): string {
  const tx = btc.Transaction.fromPSBT(base64.decode(psbtBase64));
  for (const i of inputs) tx.signIdx(keys.secret, i);
  return base64.encode(tx.toPSBT());
}

export const xonlyHex = (k: Pick<Keys, "xonly">) => hex.encode(k.xonly);
