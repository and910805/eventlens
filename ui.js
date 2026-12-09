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
 const channels=r.Coverage||[];
 const security=channels.find(c=>c.Channel==="Security");
 const limited=r.Mode==="local"&&(!security||security.State!=="read");
 const list=by("coverage");list.hidden=channels.length===0;
 list.replaceChildren(...channels.map(c=>mk("li",c.Channel+"："+(c.State==="unread"?"未能讀取":c.State==="partial"?"部分結果（"+c.Count+" 筆）":c.Count?"已讀（"+c.Count+" 筆符合條件）":"已讀，沒有符合條件的事件"))));
 by("total").textContent=r.Scanned;
 by("count").textContent=limited&&!r.FindingTotal?"資料不足":r.FindingTotal;
 by("hosts").textContent=r.Hosts;
 const f=by("findings");f.replaceChildren();
 if(limited)f.append(mk("p","本機 Security 資料不完整，不能據此判定有無異常登入或清除安全性日誌。若有讀到轉送事件，仍會列出其中的命中。"));
 if(r.Findings.length===0&&!limited)f.append(mk("p","已讀取的資料沒有命中目前規則；這不是沒有異常的證明。"));
 if(r.FindingTotal>r.Findings.length)f.append(mk("p","共 "+r.FindingTotal+" 組，只顯示最近 "+r.Findings.length+" 組。"));
 r.Findings.forEach((row,i)=>{const b=mk("button",row.Title,"finding");b.type="button";b.append(mk("small",row.Events.length+" 筆對照紀錄"));b.setAttribute("aria-pressed",String(i===0));b.onclick=()=>{for(const n of f.querySelectorAll("button"))n.setAttribute("aria-pressed","false");b.setAttribute("aria-pressed","true");evidence(row)};f.append(b)});
 evidence(r.Findings[0]);
 renderEventOverview(r);
 showTopology(r);
}
function renderEventOverview(r){
 const select=by("kind-filter");
 const counts=r.EventCounts||{};
 select.replaceChildren(mk("option","全部類型："+r.Scanned+" 筆"));
 select.firstElementChild.value="";
 for(const [key,label] of Object.entries(kinds)){
  const choice=mk("option",label+"："+(counts[key]||0)+" 筆");choice.value=key;select.append(choice);
 }
 function filter(){
  const key=select.value;
  const matching=key?r.Events.filter(e=>e.Kind===key):r.Events;
  const total=key?(counts[key]||0):r.Scanned;
  by("filter-count").textContent="本次讀到 "+total+" 筆，表格顯示 "+matching.length+" 筆。"+(total>matching.length?"縮短分析時間以查看較早紀錄。":"");
  const rows=document.createDocumentFragment();
  for(const e of matching){const tr=mk("tr");for(const v of [utc(e),e.Host,e.Code,e.Source,e.Account,e.Record])tr.append(mk("td",String(v||"—")));rows.append(tr)}
  by("records").replaceChildren(rows);
 }
 select.onchange=filter;
 filter();
}
let caseReady=false;
let exporting=false;
async function load(mode){
 const buttons=[by("scan"),by("demo")];buttons.forEach(b=>b.disabled=true);
 caseReady=false;by("export").disabled=true;by("export-status").textContent="";by("status").textContent="正在地端讀取與分析…";
 try{const body=JSON.stringify({hours:Number(by("range").value),forwarded:by("forwarded").checked});
  const res=await fetch(mode==="demo"?"api/demo":"api/scan",mode==="demo"?{}:{method:"POST",headers:{"Content-Type":"application/json"},body});
  if(!res.ok)throw Error("無法完成，請重試。");render(await res.json());caseReady=true;
 }catch{by("status").textContent="未能完成本次分析；請確認工具仍開啟，再重試。"}finally{buttons.forEach(b=>b.disabled=false);by("export").disabled=!caseReady||exporting}
}
by("scan").onclick=()=>load("scan");by("demo").onclick=()=>load("demo");
by("export").onclick=async()=>{
 if(!caseReady||exporting)return;
 exporting=true;by("export").disabled=true;
 try{
  const res=await fetch("api/export",{method:"POST"});
  if(!res.ok)throw Error("Export failed");
  const url=URL.createObjectURL(await res.blob());
  const link=document.createElement("a");link.href=url;link.download="eventlens-redacted-case.json";link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  by("export-status").textContent="摘要已下載到本機，未傳送給任何 AI。";
 }catch{by("export-status").textContent="無法下載摘要；請重跑分析或載入示範後重試。";}
 finally{exporting=false;by("export").disabled=!caseReady;}
};
by("sysmon-guide").onclick=()=>{by("sysmon-status").textContent="";by("sysmon-dialog").showModal()};
by("sysmon-cancel").onclick=()=>by("sysmon-dialog").close();
by("sysmon-init").onclick=async()=>{
 const status=by("sysmon-status"),button=by("sysmon-init");
 if(!window.confirm("這會嘗試初始化內建 Sysmon，開始記錄之後的活動。若 Windows 要求管理員確認，請在該視窗自行決定。要繼續嗎？"))return;
 button.disabled=true;
 try{const res=await fetch("api/sysmon-initialize",{method:"POST"});if(!res.ok){status.textContent=(await res.text()).trim();return}status.textContent="終端機已啟動。請確認它顯示安裝結果；這裡還沒有驗證 Sysmon 服務已啟用。"}
 catch{status.textContent="無法開啟初始化終端機，請確認工具仍在執行。"}finally{button.disabled=false}
};
by("sysmon-open").onclick=async()=>{
 const status=by("sysmon-status"),button=by("sysmon-open");button.disabled=true;
 try{const res=await fetch("api/sysmon-settings",{method:"POST"});if(!res.ok)throw Error("Open failed");status.textContent="已請 Windows 開啟設定。回到 EventLens 前請先完成啟用與初始化。"}
 catch{status.textContent="未能開啟。可在開始功能表搜尋「開啟或關閉 Windows 功能」。"}finally{button.disabled=false}
};
by("close").onclick=async()=>{try{await fetch("api/close",{method:"POST"})}catch{}document.querySelector("main").textContent="EventLens 已結束。可以關閉這個分頁。"};
load("demo");