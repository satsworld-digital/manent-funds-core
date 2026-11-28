// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import { mnemonicToSeed } from '@scure/bip39';

type SeedDeriver = (password: Uint8Array, salt: Uint8Array, iterations: number, length: number) => Promise<Uint8Array>;
let nativeSeed: SeedDeriver | null = null;
/** Optional system PBKDF2; keeps the standard implementation as a compatibility fallback. */
export function useNativeWalletSeed(derive: SeedDeriver | null) { nativeSeed = derive; }

/** Identical to BIP-39 mnemonicToSeed(words.join(' ')) with the app's empty passphrase. */
export async function walletSeed(words: string[]): Promise<Uint8Array> {
  const phrase = words.join(' ').normalize('NFKD');
  if (![12, 15, 18, 21, 24].includes(phrase.split(' ').length)) throw new Error('Invalid mnemonic');
  if (nativeSeed) {
    try {
      const seed = await nativeSeed(new TextEncoder().encode(phrase), new TextEncoder().encode('mnemonic'), 2048, 64);
      if (seed instanceof Uint8Array && seed.length === 64) return seed;
    } catch { /* Same algorithm below if native support is absent or fails. */ }
  }
  return mnemonicToSeed(phrase);
}
