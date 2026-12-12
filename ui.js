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
let caseReady=false, exporting=false, analysisLoading=false, scanToastTimer, lastLocalScan="";
const scanLabel=by("scan").textContent;
function scanFeedback(state,label,showToast){
 const feedback=by("scan-feedback"),toast=by("scan-toast");
 feedback.dataset.state=state;feedback.textContent=label;
 if(!showToast)return;
 clearTimeout(scanToastTimer);toast.hidden=false;toast.dataset.state=state;toast.textContent=label;
 scanToastTimer=setTimeout(()=>{toast.hidden=true;toast.textContent="";},8500);
}
function localScanOutcome(r,stamp){
 const coverage=r.Coverage||[];
 if(!coverage.some(c=>c.State==="read"||c.State==="partial"))return {state:"error",text:"這次未能讀取任何事件通道。可查看下方說明後重試。"};
 const partial=coverage.some(c=>c.State!=="read");
 const count=Number(r.Scanned)||0, hits=Number(r.FindingTotal)||0;
 if(partial) return {state:"partial",text:stamp+" 部分完成：讀到 "+count+" 筆，仍有通道不完整。"};
 if(count===0) return {state:"empty",text:stamp+" 分析完成：選定區間沒有符合條件的事件。"};
 return {state:"success",text:stamp+" 分析完成：讀到 "+count+" 筆，"+(hits?"命中 "+hits+" 項規則。":"未命中目前規則。")};
}
async function load(mode){
 if(analysisLoading)return;
 analysisLoading=true;
 const scan=by("scan"),demo=by("demo"),isLocal=mode==="scan";
 scan.disabled=true;demo.disabled=true;
 caseReady=false;by("export").disabled=true;by("export-status").textContent="";
 if(isLocal){
  scan.textContent="正在分析…";scan.setAttribute("aria-busy","true");
  scanFeedback("busy","正在讀取及分析本機事件，請稍候…",false);
 }
 by("status").textContent=isLocal?"正在地端讀取與分析…":"正在開啟合成示例…";
 let serverBusy=false;
 try{
  const body=JSON.stringify({hours:Number(by("range").value),forwarded:by("forwarded").checked});
  const res=await fetch(isLocal?"api/scan":"api/demo",isLocal?{method:"POST",headers:{"Content-Type":"application/json"},body}:{});
  if(!res.ok){serverBusy=res.status===409;throw Error("Scan request failed");}
  const report=await res.json();render(report);caseReady=true;
  if(isLocal){
   const stamp=new Date().toLocaleTimeString("zh-TW",{hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false});
   const outcome=localScanOutcome(report,stamp);
   if(outcome.state!=="error")lastLocalScan=stamp;
   scanFeedback(outcome.state,outcome.text,true);
  }else{
   scanFeedback("idle",lastLocalScan?"目前顯示合成示例；上次本機分析："+lastLocalScan+"。":"目前顯示合成示例，尚未讀取本機紀錄。",false);
  }
 }catch{
  by("status").textContent="未能完成本次分析；請確認工具仍開啟，再重試。";
  if(isLocal)scanFeedback("error",serverBusy?"已有另一個本機分析正在進行，請稍候再試。":"這次分析未完成。畫面可能仍是先前的結果，請重試。",true);
 }finally{
  analysisLoading=false;scan.disabled=false;demo.disabled=false;scan.textContent=scanLabel;scan.removeAttribute("aria-busy");
  by("export").disabled=!caseReady||exporting;
 }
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
let sysmonPollTimer, sysmonPollRunning=false, sysmonRequesting=false, sysmonRequested=0, sysmonAnnounced=0;
function updateSysmon(job){
 const status=by("sysmon-status"),button=by("sysmon-init");
 if(job.message)status.textContent=job.message;
 button.disabled=Boolean(job.active)||sysmonRequesting;
 if(job.state==="success"&&job.id===sysmonRequested&&job.id!==sysmonAnnounced){
  sysmonAnnounced=job.id;
  // Let the inline status paint before opening the browser’s one-time completion dialog.
  setTimeout(()=>window.alert(job.message),0);
 }
 clearTimeout(sysmonPollTimer);
 if(job.active&&job.state!=="uncertain")sysmonPollTimer=setTimeout(pollSysmon,1000);
}
async function pollSysmon(){
 if(sysmonPollRunning)return;
 sysmonPollRunning=true;
 try{const res=await fetch("api/sysmon-status");if(!res.ok)throw Error("Status failed");updateSysmon(await res.json());}
 catch{by("sysmon-status").textContent="無法取得初始化狀態，請確認 EventLens 仍在執行，再打開 Sysmon 設定查看。";}
 finally{sysmonPollRunning=false;}
}
by("sysmon-guide").onclick=()=>{by("sysmon-dialog").showModal();pollSysmon()};
by("sysmon-cancel").onclick=()=>by("sysmon-dialog").close();
by("sysmon-init").onclick=async()=>{
 const status=by("sysmon-status"),button=by("sysmon-init");
 if(sysmonRequesting||!window.confirm("這會嘗試初始化內建 Sysmon，開始記錄之後的活動。Windows 的管理員或授權提示須由你自行決定。要繼續嗎？"))return;
 sysmonRequesting=true;button.disabled=true;
 try{
  const res=await fetch("api/sysmon-initialize",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({confirm:true})});
  if(res.status!==202&&res.status!==409){status.textContent=(await res.text()).trim();button.disabled=false;return;}
  const job=await res.json();if(res.status===202)sysmonRequested=job.id;
  sysmonRequesting=false;updateSysmon(job);
 }catch{status.textContent="未能確認 Windows 是否已收到要求。先重新讀取狀態，不會自動重試初始化。";pollSysmon();}
 finally{sysmonRequesting=false;}
};
by("sysmon-check").onclick=async()=>{
 const status=by("sysmon-status"),button=by("sysmon-check");button.disabled=true;
 try{const res=await fetch("api/sysmon-check");if(!res.ok)throw Error("Check failed");const checked=await res.json();status.textContent=checked.Message;}
 catch{status.textContent="無法檢查目前 Sysmon 狀態。";}
 finally{button.disabled=false;}
};
by("sysmon-open").onclick=async()=>{
 const status=by("sysmon-status"),button=by("sysmon-open");button.disabled=true;
 try{const res=await fetch("api/sysmon-settings",{method:"POST"});if(!res.ok)throw Error("Open failed");status.textContent="已請 Windows 開啟設定。回到 EventLens 前請先完成啟用與初始化。"}
 catch{status.textContent="未能開啟。可在開始功能表搜尋「開啟或關閉 Windows 功能」。"}finally{button.disabled=false}
};
by("close").onclick=async()=>{try{await fetch("api/close",{method:"POST"})}catch{}document.querySelector("main").textContent="EventLens 已結束。可以關閉這個分頁。"};
load("demo");
// Selected EVTX files only; the server is the private loopback EventLens process.
const ruleForm=by("rule-form");
if(ruleForm){
 const results=by("rule-result"), rows=by("rule-rows"), level=by("rule-filter"), detail=by("rule-evidence"), status=by("rule-status"), button=by("rule-scan");
 const scanDetails=by("rule-scan-details"), engine=by("rule-engine"); let hits=[];
 const displayLevel=s=>({emer:"緊急",emergency:"緊急",crit:"重大",critical:"重大",high:"高",med:"中",medium:"中",low:"低",info:"資訊",informational:"資訊"}[String(s).toLowerCase()]||s||"未標示");
 const value=s=>s||"—";
 function showHit(hit){
  detail.replaceChildren(mk("strong",hit.Rule),mk("p","來源檔："+value(hit.File)+"　主機："+value(hit.Host)+"　頻道："+value(hit.Channel)),
    mk("p","Event ID："+value(hit.EventID)+"　Record ID："+value(hit.RecordID)+"　時間："+value(hit.Time)),
    mk("p","規則 ID："+value(hit.RuleID)),mk("p","MITRE ATT&CK："+value(hit.MITRE?.join("、"))));
 }
 function showRows(){
  detail.replaceChildren();
  const items=hits.filter(h=>!level.value||displayLevel(h.Level)===level.value);
  const frag=document.createDocumentFragment();
  for(const hit of items){
   const tr=mk("tr"), action=mk("button",hit.Rule,"quiet");
   action.type="button";action.onclick=()=>showHit(hit);
   for(const value of [hit.Time,displayLevel(hit.Level),hit.Host])tr.append(mk("td",value||"—"));
   const rule=mk("td");rule.append(action);tr.append(rule,mk("td",value(hit.Channel)));
   frag.append(tr);
  }
  rows.replaceChildren(frag);
 }
 level.onchange=showRows;
 ruleForm.onsubmit=async event=>{
  event.preventDefault();
  if(button.disabled)return;
  hits=[];results.hidden=true;scanDetails.hidden=true;scanDetails.open=false;engine.textContent="";rows.replaceChildren();detail.replaceChildren();
  const files=Array.from(by("rule-files").files);
  if(!files.length||files.length>32||files.reduce((n,f)=>n+f.size,0)>512*1024*1024){
   status.textContent="請選 1 到 32 個 EVTX 檔，合計不得超過 512 MB。";return;
  }
  const body=new FormData();
  for(const f of files)body.append("files",f);
  button.disabled=true;button.setAttribute("aria-busy","true");status.textContent="正在本機執行規則掃描…";
  try{
   const res=await fetch("api/rules",{method:"POST",body});
   if(!res.ok){status.textContent=(await res.text()).trim()||"規則掃描未完成。";return}
   const report=await res.json();
   hits=report.Hits;
   engine.textContent="偵測引擎："+report.Engine;scanDetails.hidden=false; status.textContent="已掃描 "+report.Files+" 個檔，"+report.Total+" 筆規則命中。"+
    (report.Warning?" "+report.Warning:report.Total?"":" 沒有命中不代表沒有異常。")+
    (hits.length<report.Total?" 僅顯示前 "+hits.length+" 筆，等級篩選只適用於顯示的結果。":"");
   level.replaceChildren(mk("option","全部等級"));
   level.firstElementChild.value="";
   for(const label of new Set(hits.map(h=>displayLevel(h.Level)))){const option=mk("option",label);option.value=label;level.append(option)}
   showRows();results.hidden=!hits.length;
  }catch{status.textContent="無法取得掃描結果，請確認 EventLens 仍開啟後重試。"}
  finally{button.disabled=false;button.removeAttribute("aria-busy")}
 };
}
