// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {mkdtempSync,writeFileSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import * as btc from '@scure/btc-signer';
import {hex} from '@scure/base';
import {giftTaproot,xonlyOf,keyAddress,buildSweep,sweepPlan,packTimelock,buildReveal,letterScript,encodeContent,splitKey,b64url} from '../web/lib/gift.ts';
import {encryptLetter} from '../web/lib/capsule.ts';
const script=new URL('../web/scripts/claim-gift.mjs',import.meta.url).pathname;
const guard=new URL('../experiments/loopback-only.mjs',import.meta.url).pathname;
const secret=new Uint8Array(32).fill(3),sender=new Uint8Array(32).fill(4);
const keys={height:120,recipient:xonlyOf(secret),sender:xonlyOf(sender),refund:true,refundBlocks:52560,net:'signet'};
const destination=keyAddress(xonlyOf(sender),'signet');
const card={v:1,net:'signet',h:120,r:true,rb:52560,rk:hex.encode(keys.recipient),sk:hex.encode(keys.sender),gk:hex.encode(secret),a:100000,c:'test',to:'test',b:'A'.repeat(43),d:1,s:'test',t:null,ct:null};
const coin=value=>({txid:'ab'.repeat(32),vout:0,value});
async function fixture({coins=[coin(100000)],raw={},history={}}={}){
 let broadcasts=[];
 const server=createServer(async(req,res)=>{
  if(req.url==='/blocks/tip/height')return res.end('400000');
  if(req.url.endsWith('/utxo'))return res.end(JSON.stringify(coins));
  if(req.url.endsWith('/txs'))return res.end(JSON.stringify(history[req.url.split('/')[2]]??[]));
  if(req.url.endsWith('/hex')){const b=raw[req.url.split('/')[2]];if(b)return res.end(b);res.statusCode=404;return res.end('unknown');}
  if(req.url==='/tx'&&req.method==='POST'){let b='';for await(const chunk of req)b+=chunk;broadcasts.push(b);return res.end(btc.Transaction.fromRaw(Buffer.from(b,'hex'),{allowUnknownOutputs:true,allowUnknownInputs:true,disableScriptCheck:true}).id);}
  res.statusCode=404;res.end('unknown');
 });server.listen(0,'127.0.0.1');await once(server,'listening');
 const dir=mkdtempSync(join(tmpdir(),'manent-r3-'));
 async function run(extra={},broadcast=false){const child=spawn(process.execPath,['--experimental-strip-types','--import',guard,script,'--request-stdin',...(broadcast?['--broadcast']:[])],{cwd:dir,stdio:['pipe','pipe','pipe']});let out='',err='';child.stdout.on('data',b=>out+=b);child.stderr.on('data',b=>err+=b);child.stdin.end(JSON.stringify({card:packTimelock(card),action:'claim',destination,feeRate:2,esplora:`http://127.0.0.1:${server.address().port}`,...extra}));const [code]=await once(child,'close');return{code,out,err};}
 return {run,dir,broadcasts,close:async()=>{await new Promise(r=>server.close(r));rmSync(dir,{recursive:true,force:true});}};
}
test('shared sweep policy refuses excessive or invalid fee rates before signing',()=>{
 for(const feeRate of [51,1000,Infinity,NaN,0,-1])assert.throws(()=>buildSweep({keys,utxos:[coin(1000000)],secret,to:destination,feeRate}),/fee|rate/i);
});
test('claim and refund explicitly signal replaceability while preserving height lock',()=>{
 for(const leaf of [0,1]){const tx=buildSweep({keys,utxos:[coin(100000)],secret:leaf?sender:secret,to:destination,feeRate:2,leaf});const parsed=btc.Transaction.fromRaw(Buffer.from(tx.hex,'hex'),{allowUnknownInputs:true,allowUnknownOutputs:true,disableScriptCheck:true});assert.equal(parsed.getInput(0).sequence,0xfffffffd);assert.equal(parsed.lockTime,leaf?52680:120);}
});
test('CLI refuses excessive fee rates with no signed output or broadcast',async()=>{const f=await fixture({coins:[coin(1000000)]});try{const r=await f.run({feeRate:1000},true);assert.notEqual(r.code,0);assert.match(r.err,/50|maximum|上限/);assert.equal(r.out,'');assert.equal(f.broadcasts.length,0);}finally{await f.close();}});
test('CLI and shared core use identical fee planning and expose uneconomic input state',async()=>{const f=await fixture();try{const r=await f.run();assert.equal(r.code,0,r.err);const parsed=btc.Transaction.fromRaw(Buffer.from(r.out.trim(),'hex'),{allowUnknownInputs:true,allowUnknownOutputs:true,disableScriptCheck:true});assert.equal(Number(parsed.getOutput(0).amount),sweepPlan([coin(100000)],2,destination).sent);assert.equal(parsed.getInput(0).sequence,0xfffffffd);}finally{await f.close();}
 const tiny=await fixture({coins:[coin(150)]});try{const r=await tiny.run();assert.notEqual(r.code,0);assert.match(r.err,/all UTXOs.*spending fee/i);}finally{await tiny.close();}});
test('large fee share needs approval bound to exact transaction, not a generic flag',async()=>{const f=await fixture({coins:[coin(10000)]});try{
 const r=await f.run({feeRate:10},true);assert.notEqual(r.code,0);assert.equal(f.broadcasts.length,0);assert.match(r.err,/confirmTxid/);
 const preview=await f.run({feeRate:10});assert.equal(preview.code,0,preview.err);const tx=btc.Transaction.fromRaw(Buffer.from(preview.out.trim(),'hex'),{allowUnknownInputs:true,allowUnknownOutputs:true,disableScriptCheck:true});
 const stale=await f.run({feeRate:11,confirmTxid:tx.id},true);assert.notEqual(stale.code,0);assert.equal(f.broadcasts.length,0);
 const accepted=await f.run({feeRate:10,confirmTxid:tx.id},true);assert.equal(accepted.code,0,accepted.err);assert.equal(f.broadcasts.length,1);
 }finally{await f.close();}});
test('photo recovery refuses existing file and permits a private alternate path',async()=>{
 const photo=new Uint8Array([255,216,255,1,2,3]);const sealed=await encryptLetter('synthetic letter',photo);const {server,recipient}=splitKey(b64url.decode(sealed.key));
 const body=encodeContent({net:'signet',h:120,round:1,tlock:'unused',fingerprint:sealed.fingerprint,letter:new Uint8Array(Buffer.from(sealed.ciphertext,'base64')),photo:new Uint8Array(Buffer.from(sealed.photo,'base64'))});
 const reveal=buildReveal({secret,envelope:letterScript(xonlyOf(secret),body,{opens:120}),commit:{txid:'12'.repeat(32),vout:0,value:110000},giftAddress:giftTaproot(keys).address,giftSats:100000});
 const f=await fixture({raw:{[reveal.txid]:reveal.hex}});try{writeFileSync(join(f.dir,'letter.jpg'),'keep me');const req={action:'letter',card:packTimelock({...card,t:reveal.txid,b:b64url.encode(recipient)}),serverHalf:b64url.encode(server)};
 const r=await f.run(req);assert.notEqual(r.code,0);assert.equal(readFileSync(join(f.dir,'letter.jpg'),'utf8'),'keep me');
 const alt=await f.run({...req,photoOut:'recovered.jpg'});assert.equal(alt.code,0,alt.err);assert.deepEqual(readFileSync(join(f.dir,'recovered.jpg')),Buffer.from(photo));
 }finally{await f.close();}
});
test('unknown legacy refund span never silently defaults to first candidate',async()=>{const f=await fixture();try{const legacy={...card};delete legacy.rb;const r=await f.run({card:packTimelock(legacy)});assert.notEqual(r.code,0);assert.match(r.err,/refund span|ambiguous|determine/);assert.equal(r.out,'');}finally{await f.close();}});

test('legacy history must prove payment, and conflicting spans fail closed',async()=>{
 const raw={},history={};
 for(const span of [52560,262800]){
   const k={...keys,refundBlocks:span},gift=giftTaproot(k);
   const reveal=buildReveal({secret,envelope:letterScript(xonlyOf(secret),new Uint8Array([1,2,3]),{opens:120}),commit:{txid:span.toString(16).padStart(64,'0'),vout:0,value:110000},giftAddress:gift.address,giftSats:100000});
   raw[reveal.txid]=reveal.hex;history[gift.address]=[{txid:reveal.txid}];
 }
 const legacy={...card};delete legacy.rb;
 const f=await fixture({raw,history});try{const r=await f.run({card:packTimelock(legacy)});assert.notEqual(r.code,0);assert.match(r.err,/ambiguous/);assert.equal(r.out,'');}finally{await f.close();}
 const missing=await fixture();try{const r=await missing.run({card:packTimelock({...legacy,t:'44'.repeat(32)})});assert.notEqual(r.code,0);assert.match(r.err,/404/);assert.equal(r.out,'');}finally{await missing.close();}
});
test('forged legacy transaction response and malformed UTXOs cannot produce signed transactions',async()=>{
 assert.throws(()=>sweepPlan([coin(1000),coin(1000)],2,destination),/duplicate/);
 for(const value of [-1,1.5,NaN,Infinity])assert.throws(()=>sweepPlan([coin(value)],2,destination),/invalid/);
 const reveal=buildReveal({secret,envelope:letterScript(xonlyOf(secret),new Uint8Array([1]),{opens:120}),commit:{txid:'66'.repeat(32),vout:0,value:110000},giftAddress:giftTaproot(keys).address,giftSats:100000});
 const legacy={...card,t:'44'.repeat(32)};delete legacy.rb;
 const f=await fixture({raw:{[legacy.t]:reveal.hex}});try{const r=await f.run({card:packTimelock(legacy)});assert.notEqual(r.code,0);assert.match(r.err,/transaction id mismatch/);assert.equal(r.out,'');}finally{await f.close();}
});
