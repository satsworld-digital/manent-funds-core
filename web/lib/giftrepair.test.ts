// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import {test} from 'node:test';
import assert from 'node:assert/strict';
import {repairUnpaidGift} from './giftrepair.ts';
import type {GiftDraft} from './giftseal.ts';
const old={capsuleId:'synthetic',timelock:{gk:'legacy'},body:'synthetic-ciphertext'} as unknown as GiftDraft;
test('repair archives before retirement and only then detaches',async()=>{
 const events:string[]=[];
 await repairUnpaidGift(old,{archive:()=>{events.push('archive')},retire:async()=>{events.push('retire')},detach:()=>{events.push('detach')}});
 assert.deepEqual(events,['archive','retire','detach']);
});
test('signed, broadcast, completed and ambiguous transactions cannot be rebuilt',async()=>{
 for(const phase of [{commitTx:{}},{commit:{}},{reveal:'tx'},{revealTx:{}},{done:true}]) {
 let touched=false;await assert.rejects(()=>repairUnpaidGift({...old,...phase} as GiftDraft,{archive:()=>{touched=true},retire:async()=>{touched=true},detach:()=>{touched=true}}));assert.equal(touched,false);
 }
});
test('storage and network errors never detach original',async()=>{
 for(const where of ['archive','retire']){let detached=false;
 await assert.rejects(()=>repairUnpaidGift(old,{archive:()=>{if(where==='archive')throw Error('disk')},retire:async()=>{throw Error('unknown payment')},detach:()=>{detached=true}}));assert.equal(detached,false);
 }
});
