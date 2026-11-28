// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
const script=new URL('../web/scripts/claim-gift.mjs',import.meta.url).pathname;
test('candidate refuses secrets in command-line arguments',()=>{
 const r=spawnSync(process.execPath,[script,'secret-card','--key','private-secret'],{encoding:'utf8'});
 assert.notEqual(r.status,0);assert.match(r.stderr,/request-stdin/);
 assert.ok(!r.stderr.includes('private-secret'));
});
test('candidate requires explicitly framed private stdin request',()=>{
 const r=spawnSync(process.execPath,[script,'--request-stdin'],{input:'{}',encoding:'utf8'});
 assert.notEqual(r.status,0);assert.match(r.stderr,/card/);
});

test('a password resembling a flag cannot change the requested action',()=>{
 const locked=Buffer.alloc(79);locked[0]=1;locked[1]=1;locked[2]=54;
 const card=Buffer.from(JSON.stringify({v:1,net:'signet',h:120,r:false,rk:'79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',gk:null,ek:locked.toString('base64url')})).toString('base64url');
 const guard=new URL('../experiments/loopback-only.mjs',import.meta.url).pathname;
 const r=spawnSync(process.execPath,['--import',guard,script,'--request-stdin'],{input:JSON.stringify({card,action:'claim',destination:'unused',password:'--letter'}),encoding:'utf8'});
 assert.notEqual(r.status,0);assert.match(r.stderr,/wrong password/);assert.equal(r.stdout,'');
});
