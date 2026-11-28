// Copyright (c) 2026 Satsworld Digital Limited.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {createServer} from 'node:http';
import {once} from 'node:events';
import * as btc from '@scure/btc-signer';
import {hex,base64urlnopad as b64} from '@scure/base';
import {schnorr} from '@noble/curves/secp256k1.js';
import {giftLeaves,giftTaproot,commitTaproot,letterScript,buildReveal,buildSweep,bumpReveal,revealFee,encodeContent} from '../web/lib/gift.ts';
import {encryptLetter,lockSecret} from '../web/lib/capsule.ts';
import {tlockEncrypt} from '../web/lib/drand.ts';
const root=new URL('../',import.meta.url).pathname;
if(!process.env.BITCOIND) throw Error('Set BITCOIND to an independently verified Bitcoin Core binary');
const temp=mkdtempSync(join(tmpdir(),'manent-regtest-'));
const reserve=createServer();reserve.listen(0,'127.0.0.1');await once(reserve,'listening');
const port=reserve.address().port;await new Promise(r=>reserve.close(r));
const daemon=spawn(process.env.BITCOIND,['-regtest','-server','-listen=0','-dnsseed=0','-connect=0','-discover=0','-txindex=1','-mempoolfullrbf=0',`-datadir=${temp}`,'-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1',`-rpcport=${port}`,'-fallbackfee=0.00001'],{stdio:['ignore','ignore','pipe']});
let daemonError='';daemon.stderr.on('data',b=>daemonError+=b);let cookie;let adapter;
const evidence={network:'fresh isolated regtest',core:'28.1',refundBlocks:52560,tests:[],networkAccess:'loopback only during experiment',limitations:['regtest consensus proof, not mainnet broadcast or native App integration','letter test uses historical drand round 1, not proof of future drand availability']};
const rpc=async(method,params=[],wallet=false)=>{
 const res=await fetch(`http://127.0.0.1:${port}/${wallet?'wallet/experiment':''}`,{method:'POST',headers:{Authorization:'Basic '+Buffer.from(cookie).toString('base64')},body:JSON.stringify({jsonrpc:'1.0',id:1,method,params})});
 const x=await res.json();if(x.error)throw Error(`${method}: ${x.error.message}`);return x.result;
};
const reg={...btc.TEST_NETWORK,bech32:'bcrt'};
const addr=s=>btc.Address(reg).encode(btc.OutScript.decode(s));
const secret=()=>crypto.getRandomValues(new Uint8Array(32));
const records=[];const results=evidence.tests;
try {
 for(let i=0;i<100;i++){try{cookie=readFileSync(join(temp,'regtest/.cookie'),'utf8');await rpc('getblockchaininfo');break;}catch{await new Promise(r=>setTimeout(r,100));}}
 assert.equal((await rpc('getblockchaininfo')).chain,'regtest');assert.equal(await rpc('getconnectioncount'),0);
 await rpc('createwallet',['experiment']);let miner=await rpc('getnewaddress',[],true);
 let mockTime=Math.floor(Date.now()/1000);
 const mine=async n=>{if(n>0){mockTime+=n*600;await rpc('setmocktime',[mockTime]);await rpc('generatetoaddress',[n,miner]);}};
 const toHeight=async h=>{while(await rpc('getblockcount')<h)await mine(Math.min(1000,h-await rpc('getblockcount')));};
 await mine(101);const H=120;
 const destinationSecret=secret(),destination=btc.p2tr(schnorr.getPublicKey(destinationSecret),undefined,btc.TEST_NETWORK).address;
 miner=addr(btc.p2tr(schnorr.getPublicKey(secret()),undefined,btc.TEST_NETWORK).script); // do not retain 52,560 mining outputs in the temporary wallet
 const beacon=JSON.parse(readFileSync(join(root,'experiments/drand-round-1.json'),'utf8'));
 const payload='Manent isolated offline recovery proof — no real funds';
 async function fund(name,span=52560,replace=false){
  const receiver=secret(),sender=secret(),revealKey=secret();
  const keys={height:H,recipient:schnorr.getPublicKey(receiver),sender:schnorr.getPublicKey(sender),refund:true,refundBlocks:span,net:'signet'};
  const gift=giftTaproot(keys), encrypted=await encryptLetter(payload,null,'test-only-password');
  const body=encodeContent({net:'signet',h:H,round:1,tlock:await tlockEncrypt(1,new Uint8Array(Buffer.from(encrypted.key,'base64'))),fingerprint:encrypted.fingerprint,letter:new Uint8Array(Buffer.from(encrypted.ciphertext,'base64')),photo:null});
  const envelope=letterScript(schnorr.getPublicKey(revealKey),body,{opens:H});
  const commit=commitTaproot(revealKey,envelope,'signet');
  const ctid=await rpc('sendtoaddress',[addr(commit.script),0.0011],true);
  const ct=await rpc('getrawtransaction',[ctid,true]);const vout=ct.vout.find(v=>v.scriptPubKey.hex===hex.encode(commit.script)).n;
  if(replace) await mine(1); // commit confirmed before reveal replacement
  const options={secret:revealKey,envelope,commit:{txid:ctid,vout,value:110000},giftAddress:gift.address,giftSats:100000};
  let reveal=buildReveal({...options,...(replace?{change:destination,fee:revealFee(revealKey,envelope,gift.address,100000,1,destination)}:{})});
  if(replace){
    await rpc('sendrawtransaction',[reveal.hex]);const old=reveal;
    const replacement=bumpReveal({...options,change:destination,lastFee:old.fee,feeRate:5});assert.ok(replacement);
    await rpc('sendrawtransaction',[replacement.hex]);const pool=await rpc('getrawmempool');assert.ok(pool.includes(replacement.txid));assert.ok(!pool.includes(old.txid));
    const parsed=await rpc('decoderawtransaction',[replacement.hex]);assert.equal(parsed.vout[0].value,0.001);assert.equal(parsed.vout[0].scriptPubKey.hex,hex.encode(gift.script));
    assert.equal(parsed.vin[0].txinwitness.at(-2),(await rpc('decoderawtransaction',[old.hex])).vin[0].txinwitness.at(-2));
    results.push({test:'confirmed commit: unconfirmed reveal replaced, gift and inscription unchanged, opt-in RBF policy',passed:true,oldTxid:old.txid,newTxid:replacement.txid});
    reveal=replacement;
  }
  assert.equal(await rpc('sendrawtransaction',[reveal.hex]),reveal.txid);await mine(1);
  const card={v:1,c:'synthetic',net:'signet',h:H,r:true,rb:span,rk:hex.encode(keys.recipient),sk:hex.encode(keys.sender),gk:null,ek:b64.encode(await lockSecret(receiver,'test-only-password',keys.recipient)),a:100000,to:'isolated-test',b:b64.encode(new Uint8Array(32)),d:1,s:'synthetic',t:reveal.txid,pw:1};
  const rec={name,receiver,sender,keys,gift,card,utxos:[{txid:reveal.txid,vout:0,value:100000}]};records.push(rec);return rec;
 }
 const a=await fund('claim'),b=await fund('refund'),c=await fund('offline');
 const race=await fund('race-claim-first'),legacy=await fund('legacy',262800);
 await fund('reveal-rbf',52560,true);
 // 330 sats is standard P2TR dust-floor, but uneconomic at 5 sat/vB; do not weaken relay policy.
 for(const value of [330,20000]) {const id=await rpc('sendtoaddress',[addr(c.gift.script),value/1e8],true);const tx=await rpc('getrawtransaction',[id,true]);const v=tx.vout.find(v=>v.scriptPubKey.hex===hex.encode(c.gift.script));c.utxos.push({txid:id,vout:v.n,value});}
 await mine(1);
 const sweep=(r,refund=false)=>buildSweep({keys:r.keys,utxos:r.utxos,secret:refund?r.sender:r.receiver,to:destination,feeRate:2,leaf:refund?1:0});
 const reject=async(label,raw)=>{const [r]=await rpc('testmempoolaccept',[[raw]]);assert.equal(r.allowed,false,label);results.push({test:label,passed:true,reason:r['reject-reason']});};
 await reject('claim before H rejected by Core',sweep(a).hex);
 // An attacker with the legitimate key must not bypass H by lowering nLockTime.
 const malicious=new btc.Transaction({allowUnknownInputs:true,allowUnknownOutputs:true,disableScriptCheck:true,lockTime:0});
 const entry=a.gift.tapLeafScript.find(([,bytes])=>hex.encode(bytes.slice(0,-1))===hex.encode(giftLeaves(a.keys)[0]));
 malicious.addInput({txid:a.utxos[0].txid,index:0,sequence:0xfffffffe,witnessUtxo:{script:a.gift.script,amount:100000n},tapLeafScript:[entry]});
 malicious.addOutputAddress(destination,99500n,btc.TEST_NETWORK);malicious.signIdx(a.receiver,0);
 const inp=malicious.getInput(0),[cb,sv]=inp.tapLeafScript[0];
 malicious.updateInput(0,{finalScriptWitness:[inp.tapScriptSig[0][1],sv.slice(0,-1),btc.TaprootControlBlock.encode(cb)]},true);
 await reject('legitimate key cannot bypass CLTV by lowering nLockTime',malicious.hex);
 await toHeight(H);const claim=sweep(a);await rpc('sendrawtransaction',[claim.hex]);await mine(1);
 assert.equal(await rpc('gettxout',[a.utxos[0].txid,0]),null);assert.ok(await rpc('gettxout',[claim.txid,0]));results.push({test:'claim after H confirmed',passed:true,txid:claim.txid});
 await reject('refund before H+52560 rejected by Core',sweep(b,true).hex);
 if(process.argv.includes('--boundary-only')) {
  writeFileSync(join(root,'evidence/boundary-results.json'),JSON.stringify(evidence,null,2)+'\n');
  console.log(JSON.stringify(evidence,null,2));
 } else {
 adapter=createServer(async(req,res)=>{try{
  const path=req.url;
  if(path==='/blocks/tip/height')return res.end(String(await rpc('getblockcount')));
  const found=path.match(/^\/address\/([^/]+)\/utxo$/);
  if(found){const r=records.find(r=>r.gift.address===found[1]);const list=[];for(const u of r?.utxos??[])if(await rpc('gettxout',[u.txid,u.vout]))list.push(u);return res.end(JSON.stringify(list));}
  const history=path.match(/^\/address\/([^/]+)\/txs$/);
  if(history){const rec=records.find(r=>r.gift.address===history[1]);return res.end(JSON.stringify(rec?[{txid:rec.card.t}]:[]));}
  const tx=path.match(/^\/tx\/([0-9a-f]+)\/hex$/);if(tx)return res.end(await rpc('getrawtransaction',[tx[1]]));
  if(path==='/tx'&&req.method==='POST'){let raw='';for await(const b of req)raw+=b;return res.end(await rpc('sendrawtransaction',[raw]));}
  res.statusCode=404;res.end('unsupported experiment route');
 }catch(e){res.statusCode=400;res.end(e.message);}});
 adapter.listen(0,'127.0.0.1');await once(adapter,'listening');
 async function cli(r,action,broadcast=false,extra={}){
  const request={card:b64.encode(new TextEncoder().encode(JSON.stringify(r.card))),action,destination,esplora:`http://127.0.0.1:${adapter.address().port}`,password:'test-only-password',feeRate:2,...extra};
  const child=spawn(process.execPath,['--import',join(root,'experiments/loopback-only.mjs'),join(root,'web/scripts/claim-gift.mjs'),'--request-stdin',...(broadcast?['--broadcast']:[])],{stdio:['pipe','pipe','pipe']});
  let out='',err='';child.stdout.on('data',b=>out+=b);child.stderr.on('data',b=>err+=b);child.stdin.end(JSON.stringify(request));const [status]=await once(child,'close');return{status,out,err};
 }
 const wrong=await cli(c,'claim',false,{password:'wrong-password'});assert.notEqual(wrong.status,0);assert.match(wrong.err,/wrong password/);results.push({test:'wrong card password rejected without broadcast',passed:true});
 const dry=await cli(c,'claim',false,{feeRate:5});assert.equal(dry.status,0,dry.err);assert.equal(await rpc('getmempoolinfo').then(x=>x.size),0);results.push({test:'independent CLI defaults to no broadcast',passed:true});
 const recovered=await cli(c,'claim',true,{feeRate:5});assert.equal(recovered.status,0,recovered.err);await mine(1);assert.ok(await rpc('gettxout',[recovered.out.trim(),0]));results.push({test:'Satsworld absent, password card claim confirmed',passed:true,txid:recovered.out.trim()});
 const recoveredRaw=await rpc('getrawtransaction',[recovered.out.trim(),true]);assert.equal(recoveredRaw.vin.length,2);assert.ok(await rpc('gettxout',[c.utxos[1].txid,c.utxos[1].vout]));
 results.push({test:'multi-input claim merges 100000 and 20000, leaves uneconomic standard 330-sat output unspent',passed:true});
 for(const rec of [b,legacy])for(const historyOnly of [false,true]){
   const old={...rec.card};delete old.rb;if(historyOnly)old.t=null;
   const check=await cli(rec,'claim',false,{card:b64.encode(new TextEncoder().encode(JSON.stringify(old)))});assert.equal(check.status,0,check.err);
   const [accept]=await rpc('testmempoolaccept',[[check.out.trim()]]);assert.equal(accept.allowed,true);
   assert.match(check.err,new RegExp(`refund ${rec.keys.refundBlocks} blocks`));
   results.push({test:`legacy no-rb card ${rec.keys.refundBlocks} via ${historyOnly?'history':'reveal'} matches real chain`,passed:true});
 }
 const spent={...a.card};delete spent.rb;spent.t=null;const spentCheck=await cli(a,'claim',false,{card:b64.encode(new TextEncoder().encode(JSON.stringify(spent)))});assert.notEqual(spentCheck.status,0);assert.match(spentCheck.err,/nothing at the gift/);assert.match(spentCheck.err,/refund 52560 blocks/);results.push({test:'spent legacy output retains span identity via transaction history',passed:true});
 const letter=await cli(c,'letter',false,{beacon});assert.equal(letter.status,0,letter.err);assert.equal(letter.out.trim(),payload);results.push({test:'Satsworld absent, on-chain ciphertext and cached drand beacon recover password letter',passed:true});
 if(!process.argv.includes('--recovery-only')) {
 await rpc('unloadwallet',['experiment']); // mining no longer needs a wallet; avoid per-block wallet database work
 await toHeight(H+52560);
 const [claimReady]=await rpc('testmempoolaccept',[[sweep(b).hex]]);assert.equal(claimReady.allowed,true);
 const [refundReady]=await rpc('testmempoolaccept',[[sweep(b,true).hex]]);assert.equal(refundReady.allowed,true);
 results.push({test:'after H+R both claim and refund are independently valid before either confirms',passed:true});
 const raceClaim=sweep(race);await rpc('sendrawtransaction',[raceClaim.hex]);await mine(1);
 await reject('after H+R claim confirms first, refund then rejected',sweep(race,true).hex);
 const refunded=await cli(b,'refund',true,{key:hex.encode(b.sender)});assert.equal(refunded.status,0,refunded.err);await mine(1);assert.ok(await rpc('gettxout',[refunded.out.trim(),0]));results.push({test:'independent refund confirmed after full 52560-block delay',passed:true,txid:refunded.out.trim()});
 await reject('already claimed gift cannot refund',sweep(a,true).hex);
 await reject('already refunded gift cannot claim',sweep(b).hex);
 }
 evidence.finalHeight=await rpc('getblockcount');evidence.peerCount=await rpc('getconnectioncount');
 writeFileSync(join(root,process.argv.includes('--recovery-only')?'evidence/recovery-final-results.json':'evidence/regtest-r5-results.json'),JSON.stringify(evidence,null,2)+'\n');console.log(JSON.stringify(evidence,null,2));
 }
} finally {
 if(adapter)await new Promise(r=>adapter.close(r));
 try{await rpc('stop');}catch{}
 if(daemon.exitCode===null){await Promise.race([once(daemon,'exit'),new Promise(r=>setTimeout(r,5000))]);}
 if(daemon.exitCode===null)daemon.kill('SIGTERM');
 if(daemon.exitCode!==null)rmSync(temp,{recursive:true,force:true});
 if(daemonError)console.error(daemonError);
}
