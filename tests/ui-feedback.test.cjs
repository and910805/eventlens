"use strict";
const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),path=require("node:path"),vm=require("node:vm");
const source=fs.readFileSync(path.join(__dirname,"..","ui.js"),"utf8").replace(/\bload\("demo"\);\s*$/,"");

function env(){
 const els=new Map(),scheduled=new Map(),alerts=[];
 let id=0;
 const node=()=>({textContent:"",dataset:{},disabled:false,hidden:true,attributes:{},setAttribute(k,v){this.attributes[k]=v;},removeAttribute(k){delete this.attributes[k];}});
 const element=(key)=>{if(!els.has(key))els.set(key,node());return els.get(key);};
 element("scan").textContent="開始分析 ↗";
 element("range").value="24";
 element("forwarded").checked=false;
 const ctx=vm.createContext({
  document:{getElementById:element},
  window:{alert:msg=>alerts.push(msg),confirm:()=>true},
  setTimeout:(f,ms)=>{const key=++id;scheduled.set(key,{f,ms});return key;},clearTimeout:key=>scheduled.delete(key),
  fetch(){throw Error("Unexpected fetch");},
 });
 vm.runInContext(source+"\nrender=()=>{};",ctx);
 function run(code){return vm.runInContext(code,ctx);}
 function flush(ms){
  for(const [k,{f,ms:delay}] of [...scheduled.entries()])if(ms===delay){scheduled.delete(k);f();}
 }
 return {element,ctx,alerts,run,flush};
}

test("scan shows busy instantly and does not start an overlapping request",async()=>{
 const {ctx,element,run}=env();
 let calls=0,release;
 ctx.fetch=()=>{calls++;return new Promise(resolve=>{release=resolve;});};
 const first=run('load("scan")');
 assert.equal(element("scan-feedback").dataset.state,"busy");
 assert.equal(element("scan").attributes["aria-busy"],"true");
 assert.equal(element("scan").disabled,true);
 await run('load("scan")');
 assert.equal(calls,1);
 release({ok:true,json:async()=>({Coverage:[{State:"read"},{State:"unread"}],Scanned:11,FindingTotal:0})});
 await first;
 assert.equal(element("scan-feedback").dataset.state,"partial");
 assert.match(element("scan-feedback").textContent,/讀到 11 筆/);
 assert.equal(element("scan-toast").hidden,false);
 assert.equal(element("scan").disabled,false);
 assert.equal(element("scan").attributes["aria-busy"],undefined);
});

test("empty, no readable coverage, healthy and HTTP busy are distinct; toast is nonblocking",async()=>{
 const {ctx,element,run,flush}=env();
 for(const [state,report,pattern] of [
  ["empty",{Coverage:[{State:"read"}],Scanned:0},/沒有符合條件/],
  ["success",{Coverage:[{State:"read"}],Scanned:6,FindingTotal:0},/未命中目前規則/],
  ["error",{Coverage:[{State:"unread"}],Scanned:0},/未能讀取任何/],
 ]){
  ctx.fetch=async()=>({ok:true,json:async()=>report});
  await run('load("scan")');
  assert.equal(element("scan-feedback").dataset.state,state);
  assert.match(element("scan-feedback").textContent,pattern);
  assert.equal(element("scan-toast").hidden,false);
  flush(8500);
  assert.equal(element("scan-toast").hidden,true);
  assert.match(element("scan-feedback").textContent,pattern);
 }
 ctx.fetch=async()=>({ok:false,status:409});
 await run('load("scan")');
 assert.equal(element("scan-feedback").dataset.state,"error");
 assert.match(element("scan-feedback").textContent,/另一個本機分析/);
});

test("only our confirmed Sysmon request alerts once, and only on verified success",()=>{
 const {element,run,alerts,flush}=env();
 run('sysmonRequested=42;updateSysmon({id:42,state:"verifying",active:true,message:"正在核對"});');
 assert.equal(alerts.length,0);
 assert.equal(element("sysmon-init").disabled,true);
 run('updateSysmon({id:42,state:"unverified",active:false,message:"通道無法讀取"});');
 flush(0);
 assert.equal(alerts.length,0);
 assert.match(element("sysmon-status").textContent,/無法讀取/);
 run('updateSysmon({id:41,state:"success",active:false,message:"非本次請求"});');
 flush(0);
 assert.equal(alerts.length,0);
 run('updateSysmon({id:42,state:"success",active:false,message:"好了，服務正在執行，通道可讀。"});');
 run('updateSysmon({id:42,state:"success",active:false,message:"相同成功事件"});');
 flush(0);
 assert.deepEqual(alerts,["好了，服務正在執行，通道可讀。"]);
});
