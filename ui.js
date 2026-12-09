"use strict";
const by=id=>document.getElementById(id);
const mk=(tag,text,cl)=>{const x=document.createElement(tag);if(text)x.textContent=text;if(cl)x.className=cl;return x};
const kinds={success:"登入成功",failure:"登入失敗",auditclear:"安全性日誌清除",share:"共享物件存取檢查",network:"Sysmon 網路連線",service:"服務安裝"};
const utc=e=>e.At?e.At.replace("T"," ").replace(/(\.\d+)?Z$/,"Z"):"—";
function evidence(f){
 const box=by("evidence");box.replaceChildren();
 if(!f){box.append(mk("p","選擇可疑組合後，會顯示來源關係和可回查的紀錄編號。"));return}
 const d=mk("div","","detail");d.append(mk("strong",f.Title),mk("p",f.Reason),mk("p",f.Caution));box.append(d);
 const last=f.Events.at(-1),source=f.Events.find(e=>e.Source);
 const g=mk("div","","relation");g.append(mk("span",source?.Source||"來源未記錄","node"),mk("span",source?"→ "+(kinds[last.Kind]||"事件"):"⋯ 無來源關聯","edge"),mk("span",last.Host||"主機未記錄","node"));box.append(g);
 for(const e of f.Events)box.append(mk("div",utc(e)+" · "+(kinds[e.Kind]||e.Kind)+" · "+e.Host+" / "+e.Channel+" / #"+e.Record,"evidence-item"));
}
function render(r){
 by("status").textContent=(r.Notes||[]).join("　");
 by("mode").textContent=r.Mode==="demo"?"● 合成示範":"● 地端分析";
 by("total").textContent=r.Scanned;by("count").textContent=r.Findings.length;
 by("hosts").textContent=new Set(r.Events.map(e=>e.Host).filter(Boolean)).size;
 const f=by("findings");f.replaceChildren();
 if(r.Findings.length===0)f.append(mk("p","沒有命中目前的規則；這不是沒有異常的證明。"));
 r.Findings.forEach((row,i)=>{const b=mk("button",row.Title,"finding");b.type="button";b.append(mk("small",row.Events.length+" 筆對照紀錄"));b.setAttribute("aria-pressed",String(i===0));b.onclick=()=>{for(const n of f.querySelectorAll("button"))n.setAttribute("aria-pressed","false");b.setAttribute("aria-pressed","true");evidence(row)};f.append(b)});
 evidence(r.Findings[0]);
 const rows=document.createDocumentFragment();
 for(const e of r.Events){const tr=mk("tr");for(const v of [utc(e),e.Host,e.Code,e.Source,e.Account,e.Record])tr.append(mk("td",String(v||"—")));rows.append(tr)}
 by("records").replaceChildren(rows);
}
async function load(mode){
 const buttons=[by("scan"),by("demo")];buttons.forEach(b=>b.disabled=true);by("status").textContent="正在地端讀取與分析…";
 try{const body=JSON.stringify({hours:Number(by("range").value),forwarded:by("forwarded").checked});
  const res=await fetch(mode==="demo"?"api/demo":"api/scan",mode==="demo"?{}:{method:"POST",headers:{"Content-Type":"application/json"},body});
  if(!res.ok)throw Error("無法完成，請重試。");render(await res.json());
 }catch{by("status").textContent="未能完成本次分析；請確認工具仍開啟，再重試。"}finally{buttons.forEach(b=>b.disabled=false)}
}
by("scan").onclick=()=>load("scan");by("demo").onclick=()=>load("demo");
by("close").onclick=async()=>{try{await fetch("api/close",{method:"POST"})}catch{}document.querySelector("main").textContent="EventLens 已結束。可以關閉這個分頁。"};
load("demo");