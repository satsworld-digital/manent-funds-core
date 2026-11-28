// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import assert from 'node:assert/strict';
import {pbkdf2Sync} from 'node:crypto';
import {test} from 'node:test';
import {mnemonicToSeed} from '@scure/bip39';
import {walletSeed,useNativeWalletSeed} from './walletseed.ts';
const words='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'.split(' ');
test('native BIP39 preserves parameters, normalization and output',async()=>{
 useNativeWalletSeed(async(p,s,c,n)=>{assert.equal(c,2048);assert.equal(n,64);assert.equal(new TextDecoder().decode(s),'mnemonic');return new Uint8Array(pbkdf2Sync(p,s,c,n,'sha512'))});
 try{for(const phrase of [words,Array(12).fill('é'),Array(15).fill('word'),Array(24).fill('word')])assert.deepEqual(await walletSeed(phrase),await mnemonicToSeed(phrase.join(' ')));}finally{useNativeWalletSeed(null)}
});
test('failed or malformed native result falls back without weakening derivation',async()=>{
 const expected=await mnemonicToSeed(words.join(' '));
 try{for(const f of [async()=>{throw Error('unavailable')},async()=>new Uint8Array(63)]){useNativeWalletSeed(f);assert.deepEqual(await walletSeed(words),expected)}}finally{useNativeWalletSeed(null)}
});
test('invalid phrase shape rejected before native call',async()=>{let calls=0;useNativeWalletSeed(async()=>{calls++;return new Uint8Array(64)});try{await assert.rejects(walletSeed(['bad']));assert.equal(calls,0)}finally{useNativeWalletSeed(null)}});
test('native seed preserves all BIP86 keys and addresses',async()=>{
 const {keysFromWords,keysFromWordsAsync}=await import('./keys.ts');
 useNativeWalletSeed(async(p,s,c,n)=>new Uint8Array(pbkdf2Sync(p,s,c,n,'sha512')));
 try{assert.deepEqual(await keysFromWordsAsync(words),keysFromWords(words))}finally{useNativeWalletSeed(null)}
});
