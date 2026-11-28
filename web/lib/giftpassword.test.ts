// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import {test} from 'node:test';
import assert from 'node:assert/strict';
import {encryptLetter} from './capsule.ts';
import {prepareGift,NO_GIFT,assertGiftFundingProtection, type GiftDraft} from './giftseal.ts';
import {giftSecret} from './gift.ts';
const password='test-only-long-password';
const base={rules:{network:'signet' as const,tiers:[],min_sats:50000,max_sats:1000000,refund_blocks:52560,block_seconds:600,tip:200000,esplora:'http://127.0.0.1/unused',explorer:''},chainTip:async()=>200000,walletKey:null,refundAddress:null,openAt:1800006000,now:1800000000,recipient:'synthetic',author:'synthetic',choice:{...NO_GIFT,on:true,refund:false,sats:50000}};
test('new gifts reject disabled or omitted password protection',async()=>{const sealed=await encryptLetter('test');for(const locked of [false,undefined])await assert.rejects(()=>prepareGift({...base,...sealed,locked,password:null}));});
test('new gifts reject missing, short and simple passwords',async()=>{const sealed=await encryptLetter('test',null,password);for(const pw of [null,'','123','123456789012','abcabcabcabc'])await assert.rejects(()=>prepareGift({...base,...sealed,locked:true,password:pw}));});
test('locked flag cannot disguise a letter without password encryption',async()=>{const sealed=await encryptLetter('test');await assert.rejects(()=>prepareGift({...base,...sealed,locked:true,password}));});
test('gift and letter must use the same password',async()=>{const sealed=await encryptLetter('test',null,password);await assert.rejects(()=>prepareGift({...base,...sealed,locked:true,password:'different-valid-password'}));});
test('valid password gift never exports a plaintext claim key',async()=>{const sealed=await encryptLetter('test',null,password);const r=await prepareGift({...base,...sealed,locked:true,password});assert.equal(r.draft.timelock.gk,null);assert.ok(r.draft.timelock.ek);await assert.rejects(()=>giftSecret(r.draft.timelock,'wrong'));assert.ok(await giftSecret(r.draft.timelock,password));});

test('unpaid legacy gifts blocked; signed and broadcast recovery preserved',()=>{
 const draft={timelock:{gk:'legacy'},locked:undefined} as unknown as GiftDraft;
 assert.throws(()=>assertGiftFundingProtection(draft));
 assert.throws(()=>assertGiftFundingProtection({...draft,done:true}));
 for(const phase of [{commitTx:{hex:'synthetic',txid:'synthetic',value:1}},{commit:{txid:'synthetic',vout:0,value:1}}]) assert.doesNotThrow(()=>assertGiftFundingProtection({...draft,...phase}));
 assert.throws(()=>assertGiftFundingProtection({...draft,reveal:"synthetic"}));
 assert.doesNotThrow(()=>assertGiftFundingProtection({} as GiftDraft));
});
test('new protected drafts may fund, plaintext keys may not',async()=>{
 const sealed=await encryptLetter('test',null,password);
 const result=await prepareGift({...base,...sealed,locked:true,password});
 const d={...result.draft,capsuleId:'synthetic'};
 assert.doesNotThrow(()=>assertGiftFundingProtection(d));
 assert.throws(()=>assertGiftFundingProtection({...d,timelock:{...d.timelock,gk:'plaintext'}}));
});
