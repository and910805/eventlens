
"use strict";
function showTopology(report) {
 const section=by("topology-options"), detail=by("topology-detail"), diagram=by("topology-graph");
 section.replaceChildren();detail.replaceChildren();diagram.replaceChildren();
 const edges=report.Topology||[];
 const status=by("topology-status");
 if(!edges.length){status.textContent="這次沒有可畫的來源／目的證據。登入事件若沒記 IP，或 Sysmon 沒開，不會補猜。";return}
 const labels={auth:"登入結果",share:"共用存取檢查",network:"Sysmon 網路連線"};
 const svg=(tag,attrs,text)=>{const element=document.createElementNS("http://www.w3.org/2000/svg",tag);for(const [k,v] of Object.entries(attrs))element.setAttribute(k,String(v));if(text)element.textContent=text;return element};
 const options=Object.keys(labels).filter(kind=>edges.some(e=>e.Kind===kind));
 function visible(kind) {
  for(const n of section.querySelectorAll("button"))n.setAttribute("aria-pressed",String(n.dataset.kind===kind));
  const filtered=edges.filter(e=>e.Kind===kind), list=filtered.slice(0,12);
  const cutoff=report.TopologyTotal>edges.length?" 本次有 "+report.TopologyTotal+" 組關係，僅保留事件數最多的 "+edges.length+" 組。":"";
  status.textContent="目前類別顯示 "+list.length+"／"+filtered.length+" 組。點線或按 Enter 看佐證。"+cutoff;
  diagram.replaceChildren();
  const left=[...new Set(list.map(e=>e.From))],right=[...new Set(list.map(e=>e.To))];
  const y=i=>48+i*37, height=y(Math.max(left.length,right.length)-1)+33;
  const root=svg("svg",{viewBox:"0 0 820 "+height,width:820,height,role:"group","aria-label":labels[kind]+"來源與目的圖"});
  root.append(svg("text",{x:16,y:18,class:"topo-heading"},"來源 IP"),svg("text",{x:594,y:18,class:"topo-heading"},kind==="network"?"目的 IP":"記錄這筆事件的主機"));
  function select(edge,element) {
   for(const n of root.querySelectorAll("[aria-pressed]"))n.setAttribute("aria-pressed","false");
   element.setAttribute("aria-pressed","true");
   detail.replaceChildren(mk("strong",labels[kind]+"： "+edge.From+" → "+edge.To+"（"+edge.Count+" 筆）"));
   for(const e of edge.Recent||[]) detail.append(mk("div",utc(e)+" · "+(kinds[e.Kind]||"事件")+" · "+e.Host+" / "+e.Channel+" / #"+e.Record,"evidence-item"));
  }
  const paths=[];
  for(const edge of list){
   const a=y(left.indexOf(edge.From)),b=y(right.indexOf(edge.To)),d="M 226 "+a+" C 348 "+a+", 472 "+b+", 594 "+b;
   const g=svg("g",{class:"topo-edge",role:"button",tabindex:0,"aria-pressed":"false","aria-label":edge.From+" 到 "+edge.To+"，"+edge.Count+" 筆"});
   g.append(svg("title",{},edge.From+" → "+edge.To+" · "+edge.Count+" 筆"),svg("path",{class:"topo-line",d}),svg("path",{class:"topo-hit",d}));
   g.addEventListener("click",()=>select(edge,g));
   g.addEventListener("keydown",ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();select(edge,g)}});
   paths.push(g);root.append(g);
  }
  for(const [side,nodes] of [[16,left],[594,right]])nodes.forEach((node,i)=>{
   const yy=y(i);const label=node.length>27?node.slice(0,26)+"…":node;
   const group=svg("g",{class:"topo-node"});
   group.append(svg("title",{},node),svg("rect",{x:side,y:yy-13,width:210,height:26,rx:7}),svg("text",{x:side+9,y:yy+4},label));
   root.append(group);
  });
  diagram.append(root);select(list[0],paths[0]);
 }
 for(const kind of options){
  const b=mk("button",labels[kind],"quiet");b.type="button";b.dataset.kind=kind;b.onclick=()=>visible(kind);section.append(b);
 }
 visible(options[0]);
}
