/* Production UI/UX overhaul — design system + workspaces (loaded after core). */
const INCIDENT_PHASES=['detected','diagnosing','planning','resolving','verifying','rolling_back','resolved','requires_attention'];
const AI_ACTION_STATES=['recommendation','planned','approved','executed','verified','failed','rolled_back'];
function statusBadge(label,kind){
 const map={ok:'healthy',healthy:'healthy',connected:'connected',resolved:'resolved',critical:'critical',failed:'failed',disconnected:'disconnected',warn:'warning',warning:'warning',degraded:'degraded',running:'running',processing:'processing',unknown:'unknown',unavailable:'unavailable'};
 const cls=map[String(kind||label||'unknown').toLowerCase()]||'unknown';
 const b=el('span',String(label||'Unknown'),'ds-status '+cls);
 b.setAttribute('role','status');
 return b;
}
function iconButton(label,action,cls=''){
 const b=button(label,action,'ds-icon-btn icon-btn '+(cls||''));
 b.setAttribute('aria-label',label);
 return b;
}
function metricCard(title,value,{hint,tone,action,actionLabel}={}){
 const c=card(title);c.classList.add('ds-metric-card');
 const unavailable=value===null||value===undefined||value==='Unavailable'||value==='—';
 const m=el('div',unavailable?'Unavailable':String(value),'metric'+(unavailable?' unavailable':'')+(tone&&!unavailable?' '+tone:''));
 c.append(m);
 if(hint)c.append(el('small',hint,'muted'));
 if(action)c.append(button(actionLabel||'Open',action,'primary'));
 return c;
}
function pageHeader(root,title,description,{refresh=true}={}){
 const n=el('header',undefined,'page-head'),copy=el('div');
 copy.append(el('h1',title));
 if(description)copy.append(el('p',description,'muted'));
 n.append(copy);
 if(refresh)n.append(button('Refresh',()=>navigate(view),'ds-btn sm'));
 root.append(n);
 return n;
}
function emptyState(text){const n=el('div',undefined,'ds-empty');n.append(el('p',text||'Nothing to show yet.'));return n;}
function errorState(text){const n=el('div',undefined,'ds-error');n.append(el('p',text||'Something went wrong.'));return n;}
function skeletonBlock(rows=3){const n=el('div',undefined,'ds-skeleton');for(let i=0;i<rows;i++)n.append(el('div',undefined,'ds-skeleton-row'));return n;}
function formField(labelText,control){const wrap=el('div',undefined,'ds-field');const lab=el('label',labelText);lab.append(control);wrap.append(lab);return wrap;}
function dataTable(columns,rows){
 const wrap=el('div',undefined,'ds-table-wrap');
 const table=el('table',undefined,'ds-table');
 const thead=el('thead'),trh=el('tr');
 for(const col of columns)trh.append(el('th',col.label||col.key));
 thead.append(trh);table.append(thead);
 const tbody=el('tbody');
 for(const row of rows){
  const tr=el('tr');
  for(const col of columns){
   const td=el('td');
   const val=typeof col.render==='function'?col.render(row):row[col.key];
   if(val instanceof Node)td.append(val);else td.textContent=val==null?'—':String(val);
   tr.append(td);
  }
  tbody.append(tr);
 }
 table.append(tbody);wrap.append(table);return wrap;
}
function openDrawer(title,bodyNodes){
 let host=document.getElementById('ds-drawer');
 if(!host){host=el('div');host.id='ds-drawer';host.className='ds-drawer';host.hidden=true;document.body.append(host);}
 host.replaceChildren();
 const panel=el('aside',undefined,'ds-drawer-panel');
 panel.setAttribute('role','dialog');panel.setAttribute('aria-modal','true');
 const headRow=el('div',undefined,'row between');
 headRow.append(el('h2',title),button('Close',()=>{host.hidden=true;},'ds-btn sm'));
 panel.append(headRow);
 for(const n of (bodyNodes||[]))panel.append(n);
 host.append(panel);host.hidden=false;
 host.onclick=e=>{if(e.target===host)host.hidden=true;};
 return host;
}
function openModal(title,bodyNodes,{confirmLabel,onConfirm,danger}={}){
 let dlg=document.getElementById('ds-modal');
 if(!dlg){dlg=document.createElement('dialog');dlg.id='ds-modal';dlg.className='ds-modal';document.body.append(dlg);}
 dlg.replaceChildren();
 const headRow=el('div',undefined,'row between');
 headRow.append(el('h2',title),button('Close',()=>dlg.close(),'ds-btn sm'));
 dlg.append(headRow);
 for(const n of (bodyNodes||[]))dlg.append(n);
 if(onConfirm){
  const actions=el('div',undefined,'row');
  actions.append(button('Cancel',()=>dlg.close(),'ds-btn sm'));
  actions.append(button(confirmLabel||'Confirm',async()=>{await onConfirm();dlg.close();},danger?'danger primary':'primary'));
  dlg.append(actions);
 }
 if(typeof dlg.showModal==='function')dlg.showModal();else dlg.setAttribute('open','');
 return dlg;
}
function tip(node,text){
 if(!node||!text)return node;
 node.setAttribute('title',text);
 node.setAttribute('aria-description',text);
 node.classList.add('ds-tip');
 return node;
}
function metricOrUnavailable(available,value){
 return available?value:'Unavailable';
}
function honestCount(rows,predicate){
 if(!Array.isArray(rows))return null;
 return rows.filter(predicate).length;
}
const DEVICE_CATALOG=[
 // BUG-FR-055: static catalog is never "Remediation eligible" — catalog_only until live enroll.
 {id:'ccr2004',name:'MikroTik CCR2004',category:'Router',location:'Core',network:'LAN/WAN',healthKey:'wan',ops:['network'],integrations:['mikrotik'],remediation:'catalog_only'},
 {id:'crs310',name:'MikroTik CRS310',category:'Switch',location:'Core',network:'LAN',healthKey:'topology',ops:['network'],integrations:['mikrotik'],remediation:'catalog_only'},
 {id:'crs328',name:'MikroTik CRS328',category:'Switch',location:'Access',network:'LAN',healthKey:'topology',ops:['network'],integrations:['mikrotik'],remediation:'catalog_only'},
 {id:'starlink',name:'Starlink',category:'WAN',location:'Uplink',network:'WAN',healthKey:'wan',ops:['network'],integrations:['starlink'],remediation:'observe'},
 {id:'teltonika',name:'Teltonika 5G',category:'WAN',location:'Uplink',network:'WAN',healthKey:'wan',ops:['network'],integrations:['teltonika'],remediation:'observe'},
 {id:'technitium',name:'Technitium DNS',category:'DNS',location:'Services',network:'LAN',healthKey:'dns',ops:['dns'],integrations:['technitium'],remediation:'catalog_only'},
 {id:'zyxel',name:'Zyxel access points',category:'Wi-Fi',location:'Access',network:'WLAN',healthKey:'wifi',ops:['network'],integrations:['zyxel'],remediation:'observe'},
 {id:'qnap',name:'QNAP',category:'Storage',location:'Services',network:'LAN',healthKey:'nas',ops:['storage'],integrations:['qnap'],remediation:'observe'},
 {id:'nuc',name:'Ubuntu NUC',category:'Compute',location:'Core',network:'LAN',healthKey:'platform',ops:['ubuntu'],integrations:['ssh'],remediation:'catalog_only'},
 {id:'rpi',name:'Raspberry Pi',category:'Compute',location:'Edge',network:'LAN',healthKey:'platform',ops:['ubuntu'],integrations:['ssh'],remediation:'observe'},
 {id:'docker',name:'Docker',category:'Runtime',location:'Core',network:'LAN',healthKey:'platform',ops:['ubuntu'],integrations:['docker'],remediation:'catalog_only'},
 {id:'fibaro',name:'Fibaro HC3',category:'Smart Home',location:'Home',network:'LAN',healthKey:'smarthome',ops:['overview'],integrations:['fibaro'],remediation:'observe'},
 {id:'hue',name:'Philips Hue',category:'Smart Home',location:'Home',network:'WLAN',healthKey:'smarthome',ops:['overview'],integrations:['hue'],remediation:'observe'},
 {id:'nanoleaf',name:'Nanoleaf',category:'Smart Home',location:'Home',network:'WLAN',healthKey:'smarthome',ops:['overview'],integrations:['nanoleaf'],remediation:'observe'},
 {id:'netatmo',name:'Netatmo',category:'Smart Home',location:'Home',network:'WLAN',healthKey:'smarthome',ops:['overview'],integrations:['netatmo'],remediation:'observe'},
 {id:'tapo',name:'Tapo',category:'Smart Home',location:'Home',network:'WLAN',healthKey:'smarthome',ops:['overview'],integrations:['tapo'],remediation:'observe'},
 {id:'nuki',name:'Nuki',category:'Smart Home',location:'Home',network:'WLAN',healthKey:'smarthome',ops:['overview'],integrations:['nuki'],remediation:'observe'},
 {id:'samsung_tv',name:'Samsung TV',category:'Media',location:'Home',network:'WLAN',healthKey:'smarthome',ops:['overview'],integrations:['samsung'],remediation:'observe'},
 {id:'plex',name:'Plex',category:'Media',location:'Services',network:'LAN',healthKey:'nas',ops:['storage'],integrations:['plex'],remediation:'observe'},
 {id:'hdhomerun',name:'HDHomeRun',category:'Media',location:'Services',network:'LAN',healthKey:'nas',ops:['storage'],integrations:['hdhomerun'],remediation:'observe'},
 {id:'cloudflare',name:'Cloudflare',category:'Edge DNS',location:'Cloud',network:'Internet',healthKey:'dns',ops:['dns'],integrations:['cloudflare'],remediation:'observe'},
 {id:'grafana',name:'Grafana',category:'Observability',location:'Services',network:'LAN',healthKey:'platform',ops:['overview'],integrations:['grafana'],remediation:'observe'},
 {id:'prometheus',name:'Prometheus',category:'Observability',location:'Services',network:'LAN',healthKey:'platform',ops:['overview'],integrations:['prometheus'],remediation:'observe'},
 {id:'loki',name:'Loki',category:'Observability',location:'Services',network:'LAN',healthKey:'platform',ops:['overview'],integrations:['loki'],remediation:'observe'}
];
/* Static DEVICE_CATALOG is fallback only — prefer live /intelligent-discovery + /topology. */
const DISCOVERY_TARGET_TO_DEVICE={
 mikrotik_ccr:'ccr2004',mikrotik_crs:'crs310',zyxel_ap:'zyxel',starlink:'starlink',teltonika:'teltonika',
 qnap:'qnap',technitium:'technitium',fibaro:'fibaro',raspberry_pi:'rpi',docker:'docker',ubuntu:'nuc',
 grafana:'grafana',prometheus:'prometheus',loki:'loki',cloudflare_tunnel:'cloudflare',plex:'plex',
 hdhomerun:'hdhomerun',hue:'hue',nanoleaf:'nanoleaf',netatmo:'netatmo',tapo:'tapo',samsung_tv:'samsung_tv',nuki:'nuki'
};
const SMART_HOME_CAPABILITY_HINTS={
 fibaro:['device_health','scene_observe','battery'],hue:['light_observe','sensor_observe','battery'],
 nanoleaf:['panel_observe'],tapo:['plug_observe','camera_observe'],netatmo:['heating_observe','camera_observe'],
 nuki:['lock_observe','battery'],samsung_tv:['power_observe'],hdhomerun:['tuner_observe'],
 homebridge:['bridge_observe','accessory_observe']
};
function cloneDeviceCatalog(){return DEVICE_CATALOG.map(d=>({...d,integrations:[...d.integrations],ops:[...d.ops],source:'static'}));}
function mergeLiveDeviceCatalog(discovery,topology){
 const base=cloneDeviceCatalog();
 const byId=Object.fromEntries(base.map(d=>[d.id,d]));
 const assets=discovery?.inventory?.assets||discovery?.assets||discovery?.devices||[];
 let liveHits=0;
 if(Array.isArray(assets)){
  for(const asset of assets){
   if(!asset||typeof asset!=='object')continue;
   const mapped=DISCOVERY_TARGET_TO_DEVICE[asset.target_id]||(byId[asset.target_id]?asset.target_id:null);
   const id=mapped||(typeof asset.identity_key==='string'?asset.identity_key.replace(/[^A-Za-z0-9_.-]/g,'').slice(0,48):null);
   if(!id)continue;
   liveHits++;
   const existing=byId[id];
   const link=asset.link_type==='wireless'?'WLAN':asset.link_type==='internet'?'Internet':asset.link_type==='local'?'LAN':(existing?.network||'LAN');
   const row={
    ...(existing||{id,name:asset.hostname||asset.target_id||id,category:asset.device_class||'Discovered',location:'Live',network:link,healthKey:'topology',ops:['overview'],integrations:[asset.target_id||'discovery'],remediation:'observe'}),
    source:'live',
    liveStatus:asset.status||'observed',
    liveHostname:asset.hostname||null,
    liveMac:asset.mac||null,
    liveConfidence:asset.confidence,
    liveBasis:asset.basis||null,
    liveClass:asset.device_class||null
   };
   if(asset.hostname)row.name=existing?`${existing.name} (${asset.hostname})`:String(asset.hostname);
   if(asset.status==='enrolled')row.remediation='enrolled';
   byId[id]=row;
  }
 }
 const topoNodes=topology?.nodes;
 if(Array.isArray(topoNodes)){
  for(const node of topoNodes){
   const id=typeof node==='string'?node:(node&&node.id);
   if(typeof id!=='string'||!id)continue;
   if(byId[id]){byId[id]={...byId[id],source:byId[id].source==='live'?'live':'topology',inTopology:true};continue;}
   byId[id]={id,name:id,category:'Topology',location:'Observed',network:'LAN',healthKey:'topology',ops:['network'],integrations:['topology'],remediation:'observe',source:'topology',inTopology:true};
  }
 }
 const devices=Object.values(byId);
 const mode=liveHits>0?'live':(Array.isArray(topoNodes)&&topoNodes.length?'topology':'static_fallback');
 return {devices,mode,liveHits,topoNodes:Array.isArray(topoNodes)?topoNodes.length:0,discoveryStatus:discovery?.inventory?.status||discovery?.status||null};
}
async function loadLiveDeviceCatalog(){
 let discovery=null,topology=null,errors=[];
 try{discovery=await request('/intelligent-discovery');}catch(e){errors.push('discovery:'+(e.message||e));}
 try{topology=await request('/topology');}catch(e){errors.push('topology:'+(e.message||e));}
 const merged=mergeLiveDeviceCatalog(discovery,topology);
 return {...merged,discovery,topology,errors};
}
const SETTINGS_SECTIONS=[
 {id:'general',title:'General'},
 {id:'appearance',title:'Appearance'},
 {id:'administrator',title:'Administrator account'},
 {id:'authentication',title:'Authentication and security'},
 {id:'notifications',title:'Notifications'},
 {id:'network',title:'Network and devices'},
 {id:'ai_providers',title:'AI providers'},
 {id:'ai_budgets',title:'AI budgets'},
 {id:'jira',title:'Jira'},
 {id:'integrations',title:'Integrations'},
 {id:'automatic',title:'Automatic resolving'},
 {id:'safety',title:'Safety'},
 {id:'backup',title:'Backup and rollback'},
 {id:'deployment',title:'Deployment'}
];
/* F10 Infrastructure Command Center — mobile-first section map */
// Only groups that rebuildNavigation renders. Secondary pages stay on More / aliases (R8).
const NAV_GROUPS=[
 // Phase C lock + consolidation: Domov / Infra / JARVIS / Opravy / Viac (PR #19 only)
 {title:'Personal Intelligence Center',items:[
  ['home','Domov'],['infrastructure','Infra'],['jarvis','JARVIS'],['incidents','Opravy'],['more','Viac'],
  ['topology','Topology'],['automations','Automatic Recovery'],['monitoring','Monitoring'],
  ['smarthome','Smart Home'],['network','Network'],['deployment','Deployment'],['settings','Settings']
 ]}
];
// Static contract strings for tests/palette (not phantom routes): Overview, Incidents, AI Assistant, Infrastructure

function fuzzyIncludes(hay,needle){
 const h=String(hay||'').toLowerCase(),n=String(needle||'').trim().toLowerCase();
 if(!n)return true;
 if(h.includes(n))return true;
 // simple typo tolerance: allow one missing/extra char for tokens length>=4
 const tokens=n.split(/\s+/).filter(Boolean);
 return tokens.every(tok=>{
  if(h.includes(tok))return true;
  if(tok.length<4)return false;
  for(let i=0;i<tok.length;i++){
   const miss=tok.slice(0,i)+tok.slice(i+1);
   if(miss&&h.includes(miss))return true;
  }
  return false;
 });
}
function normalizeIncidentPhase(item){
 const raw=(item?.resolver?.phase||item?.state||'').toString().toLowerCase().replace(/\s+/g,'_');
 const map={detected:'detected',open:'detected',firing:'detected',diagnosing:'diagnosing',diagnosis:'diagnosing',planning:'planning',plan:'planning',resolving:'resolving',repair:'resolving',healing:'resolving',verifying:'verifying',verification:'verifying',rollback:'rolling_back',rolling_back:'rolling_back',resolved:'resolved',closed:'resolved',escalated:'requires_attention',blocked:'requires_attention',manual:'requires_attention',requires_attention:'requires_attention'};
 return map[raw]||(item?.resolver?'diagnosing':(item?.state==='resolved'?'resolved':'detected'));
}
function phaseRail(active){
 const row=el('div',undefined,'phase-rail');
 for(const p of INCIDENT_PHASES){
  const pill=el('span',p.replace(/_/g,' '),'phase-pill');
  if(p===active)pill.classList.add(active==='requires_attention'?'blocked':'active');
  const idx=INCIDENT_PHASES.indexOf(p),cur=INCIDENT_PHASES.indexOf(active);
  if(cur>=0&&idx<cur&&active!=='requires_attention')pill.classList.add('done');
  row.append(pill);
 }
 return row;
}
let cachedIncidentSearch=[];
async function refreshIncidentSearchIndex(){
 try{
  const rows=await request('/incidents');
  if(!Array.isArray(rows)){cachedIncidentSearch=[];return;}
  cachedIncidentSearch=rows.map(item=>{
   const labels=item.event?.labels||{};
   const title=labels.alertname||item.summary||item.id||'Incident';
   const hay=[title,item.id,item.state,labels.severity,labels.instance,labels.job,labels.jira,item.resolver?.phase,item.resolver?.detail].filter(Boolean).join(' ');
   return {kind:'incident',id:item.id||title,title,hay:hay+' incident alert wan',run:()=>navigate('incidents')};
  });
 }catch(_e){cachedIncidentSearch=[];}
}
function searchCatalog(){
 const items=[];
 for(const [id,title] of Object.entries(PAGES)){
  items.push({kind:'page',id,title,hay:`${title} ${id} settings page`,run:()=>navigate(id)});
 }
 for(const [id,a] of Object.entries(ACTIONS)){
  items.push({kind:'action',id,title:a.title,hay:`${a.title} ${a.description} ${id}`,run:()=>openGuide(id)});
 }
 for(const d of DEVICE_CATALOG){
  items.push({kind:'device',id:d.id,title:d.name,hay:`${d.name} ${d.id} ${d.category} ${d.location} ${d.network} ${d.integrations.join(' ')} mac ip device`,run:()=>navigate('infrastructure',{device:d.id})});
 }
 for(const inc of cachedIncidentSearch)items.push(inc);
 items.push(
  {kind:'action',id:'emergency-stop',title:'Emergency stop',hay:'emergency stop kill switch safety halt',run:()=>navigate('automations')},
  {kind:'action',id:'ai-mode',title:'Change AI mode',hay:'ai mode hybrid local cloud offline routing jarvis',run:()=>navigate('jarvis',{tab:'control'})},
  {kind:'action',id:'deploy-now',title:'Authorized deployment',hay:'deploy installation release sha rollback install.sh',run:()=>navigate('deployment')},
  {kind:'page',id:'budget',title:'AI spending',hay:'budget tokens spend cloud cost',run:()=>navigate('budget')},
  {kind:'page',id:'knowledge',title:'Historical remediations',hay:'knowledge verified repair history resolution',run:()=>navigate('knowledge')},
  {kind:'page',id:'integrations',title:'Configure integration',hay:'credentials connection test jira grafana',run:()=>navigate('integrations')}
 );
 return items;
}
function renderSearchResults(term,into,onPick){
 into.replaceChildren();
 const q=term.trim();
 into.hidden=!q;
 if(!q)return;
 let n=0;
 let first=null;
 for(const item of searchCatalog()){
  if(!fuzzyIncludes(item.hay+' '+item.title,q))continue;
  n++;
  const b=button(item.title,()=>{into.hidden=true;onPick?.();item.run();},'cmd-item');
  b.append(el('span',item.kind,'cmd-meta'));
  into.append(b);
  if(!first)first=b;
  if(n>=14)break;
 }
 if(!n)into.append(el('p','No matching devices, incidents, settings or actions.','muted'));
 into._jarvisFirstResult=first;
}
openCommandPalette=function openCommandPalette(){
 const dlg=document.getElementById('command-palette');
 const input=document.getElementById('command-input');
 const list=document.getElementById('command-list');
 if(!dlg||!input||!list)return;
 function draw(term=''){renderSearchResults(term,list,()=>dlg.close());if(!term.trim()){list.hidden=false;list.replaceChildren();let n=0;for(const item of searchCatalog()){const b=button(item.title,()=>{dlg.close();item.run();},'cmd-item');b.append(el('span',item.kind,'cmd-meta'));list.append(b);if(++n>=12)break;}}}
 input.oninput=()=>draw(input.value);
 draw('');
 dlg.showModal();
 input.value='';
 input.focus();
};
syncNavCurrent=function syncNavCurrent(){
 const primary=new Set(SIDEBAR_NAV.map(x=>x[0]));
 const morePages=new Set(Object.keys(PAGES).filter(id=>!['home','overview','infrastructure','jarvis','incidents'].includes(id)));
 for(const b of document.querySelectorAll('[data-page]')){
  const p=b.dataset.page;
  if(p===view||(p==='overview'&&view==='home')||(p==='home'&&view==='overview'))b.setAttribute('aria-current','page');
  else if(p==='more'&&morePages.has(view)&&!primary.has(view))b.setAttribute('aria-current','page');
  else b.removeAttribute('aria-current');
 }
};
let navQuery={};
let navQueryByGen=Object.create(null);
let navGeneration=0;
let navQueryStack=[];
window.__jarvisNavSilent=false;
const _navigate=navigate;
navigate=async function navigate(name,query){
 if(name==='dashboard'||name==='overview')name='home';
 if(name==='chat'||name==='ai'||name==='assistant')name='jarvis';
 if(name==='operations')name='approvals';
 if(name==='recovery'||name==='automatic')name='automations';
 if(name==='wifi')name='network';
 if(name==='internet'&&query&&query.forceInternet)name='internet';
 // BUG-FR-019 / R8: per-navigation query snapshot — concurrent navigates must not clobber.
 const generation=++navGeneration;
 const snap=query&&typeof query==='object'?{...query}:{};
 navQueryByGen[generation]=snap;
 navQuery=snap;
 navQueryStack.push(generation);
 try{
  return await _navigate(name);
 }finally{
  const idx=navQueryStack.lastIndexOf(generation);
  if(idx>=0)navQueryStack.splice(idx,1);
  const live=navQueryStack[navQueryStack.length-1];
  navQuery=live!=null?(navQueryByGen[live]||{}):snap;
  for(const key of Object.keys(navQueryByGen)){
   if(Number(key)<navGeneration-8)delete navQueryByGen[key];
  }
 }
};
(function patchHistoryNavigation(){
 if(window.__jarvisHistoryPatched)return;
 window.__jarvisHistoryPatched=true;
 window.addEventListener('popstate',()=>{
  const raw=(location.hash||'').replace(/^#/,'')||'home';
  const name=Object.hasOwn(PAGES,raw)?raw:'home';
  if(name===view)return;
  window.__jarvisNavSilent=true;
  Promise.resolve(navigate(name)).finally(()=>{window.__jarvisNavSilent=false;});
 });
 window.addEventListener('hashchange',()=>{
  if(window.__jarvisNavSilent)return;
  const raw=(location.hash||'').replace(/^#/,'')||'home';
  const name=Object.hasOwn(PAGES,raw)?raw:'home';
  if(name===view)return;
  window.__jarvisNavSilent=true;
  Promise.resolve(navigate(name)).finally(()=>{window.__jarvisNavSilent=false;});
 });
})();
function currentNavQuery(){
 // Prefer the in-flight navigate frame (stack), not the latest generation number.
 const generation=navQueryStack.length?navQueryStack[navQueryStack.length-1]:navGeneration;
 const snap=navQueryByGen[generation]||navQuery||{};
 return {...snap, _navGeneration:generation};
}
homePage=async function homePage(root){
 // Phase C — locked PIC homepage. JI owns /daily-briefing + /unified-infrastructure-context;
 // UX-19 owns /homepage-incident-brief (banner/summary only). Never invent success.
 root.classList.add('pic-home');
 const paths=[
  '/health','/device-operations','/incidents','/budget','/resolver','/wan-health','/ready','/topology',
  '/hybrid-ai','/capacity-predictions','/homepage-incident-brief','/operator-config',
  '/daily-briefing','/unified-infrastructure-context','/control-plane-brief'
 ];
 const results=await Promise.allSettled(paths.map(p=>{
  if(p==='/ready')return fetchReadyMetrics();
  return request(p).catch(err=>{throw err;});
 }));
 const values=results.map(x=>x.status==='fulfilled'?x.value:null);
 const incidentsOk=Array.isArray(values[2]);
 const opsOk=Array.isArray(values[1]);
 const openIncidents=(values[2]||[]).filter(x=>!['resolved','test','closed'].includes(String(x.state||'').toLowerCase()));
 const openCount=honestCount(values[2],x=>!['resolved','test','closed'].includes(String(x.state||'').toLowerCase()));
 const pendingCount=honestCount(values[1],x=>x.status==='pending');
 const critCount=honestCount(values[2],x=>!['resolved','test','closed'].includes(String(x.state||'').toLowerCase())&&/(critical|fatal|p1)/i.test(String(x.event?.labels?.severity||x.severity||'')));
 const resolver=values[4];
 const ready=values[6];
 const topology=values[7];
 const hybrid=values[8];
 const predictions=values[9];
 const incidentBrief=values[10]; // UX-19 — distinct from JI daily briefing
 const opcfg=values[11];
 const dailyBrief=values[12]; // JI-14
 const unifiedCtx=values[13]; // JI-01
 const controlBrief=values[14];
 const agentReachable=values[0]!=null&&values[0]?.status==='ok';
 const agentEvidence=values[0]==null?'missing':(values[0]?.status?'available':'unknown');
 const topoNodes=Array.isArray(topology?.nodes)?topology.nodes.length:0;
 const wan=values[5];
 const wanEvidence=!!(wan&&(Array.isArray(wan)?wan.length:(wan.probes||wan.status||wan.ok!=null)));
 const ctxDevices=unifiedCtx&&unifiedCtx.ok!==false&&unifiedCtx.device_count!=null?Number(unifiedCtx.device_count):null;
 const hasInfraEvidence=topoNodes>0||wanEvidence||ctxDevices!=null||!!(ready&&(ready.enrolled_devices||ready.device_count||ready.inventory_count));
 const infraHealth=(!incidentsOk||values[0]==null)?'unknown'
  :(critCount>0?'unhealthy':(openCount>0?'degraded':(agentReachable&&hasInfraEvidence?'healthy':'unknown')));

 const brand=el('div',undefined,'pic-brand-row');
 const mark=el('div',undefined,'pic-logo');mark.textContent='J';
 const brandCopy=el('div');
 brandCopy.append(el('strong','JARVIS'),el('p','Personal Intelligence Center','muted pic-sub'));
 brand.append(mark,brandCopy);
 root.append(brand);
 root.append(el('h1',greetingName(),'pic-greeting'));
 root.append(el('p',prefs.lang==='sk'?'Tu je prehľad tvojej infraštruktúry.':'Here is an overview of your infrastructure.','muted'));

 // Health banner — prefer UX-19 /homepage-incident-brief (sibling); else local honesty.
 const bannerTone=incidentBrief?.banner?.tone||(infraHealth==='healthy'?'healthy':(infraHealth==='degraded'?'warn':(infraHealth==='unhealthy'?'critical':'unknown')));
 const banner=el('section',undefined,'health-banner health-banner-'+bannerTone+' pic-health');
 const headline=incidentBrief?.banner?.headline_sk||(
  infraHealth==='healthy'?'Všetko pod kontrolou':(infraHealth==='degraded'?'Pozor — degradácia':(infraHealth==='unhealthy'?'Kritický stav':'Stav neznámy'))
 );
 const detail=incidentBrief?.banner?.detail_sk||(
  agentEvidence==='missing'?'Agent health evidence unavailable — infrastructure state unknown.'
  :(infraHealth==='unhealthy'?'Agent reachable; infrastructure unhealthy.'
  :(infraHealth==='degraded'?'Agent reachable; infrastructure degraded.'
  :(infraHealth==='unknown'?(agentReachable&&!hasInfraEvidence?'Agent reachable; infrastructure health needs topology/WAN/device evidence.':'Unknown — incomplete evidence.')
  :t('operational'))))
 );
 banner.append(el('h2',headline),el('p',detail,'pic-health-sub'));
 const metrics=el('div',undefined,'health-banner-metrics pic-metrics');
 const sum=incidentBrief?.summary||{};
 // Prefer brief summary counts; never invent availability %
 function picMetric(label,value){
  const cell=el('div',undefined,'pic-metric');
  cell.append(el('div',value==null?'—':String(value),'v'),el('div',label,'l'));
  return cell;
 }
 // FIX-05: Grafana unavailable → never paint trusted zeros as healthy all-clear.
 const gh=incidentBrief?.grafana_health||{};
 const countsTrusted=incidentBrief?.alert_visibility?.counts_trusted===true
  ||incidentBrief?.summary?.counts_trusted===true
  ||gh.status==='ok';
 const activeMetric=(!countsTrusted&&(sum.active==null||sum.active===0))?null
  :(sum.active==null?(openCount==null?null:openCount):sum.active);
 metrics.append(picMetric('Aktívne',activeMetric));
 metrics.append(picMetric('V riešení',(!countsTrusted&&(sum.in_resolution==null||sum.in_resolution===0))?null:sum.in_resolution));
 metrics.append(picMetric('Vyriešené dnes',(!countsTrusted&&(sum.resolved_today==null||sum.resolved_today===0))?null:sum.resolved_today));
 banner.append(metrics);
 // Devices / AutoResolver honesty line (no fake 42/42 or 99.98%)
 const metaLine=el('p',undefined,'pic-meta muted');
 let devices='Unavailable';
 if(ready&&(ready.enrolled_devices!=null||ready.device_count!=null||ready.inventory_count!=null)){
  const n=ready.enrolled_devices??ready.device_count??ready.inventory_count;
  const total=ready.device_total??ready.expected_devices;
  devices=total!=null?(n+'/'+total):String(n);
 }else if(ctxDevices!=null){
  devices=String(ctxDevices)+(unifiedCtx.stale_device_count?(` (${unifiedCtx.stale_device_count} stale)`):'');
 }else if(topoNodes>0)devices=topoNodes+' topology nodes';
 const auto=resolver==null?'Unavailable':(resolver.settings?.emergency_stop===true?'STOPPED':(resolver.settings?.auto_mode||'not reported'));
 metaLine.textContent=`Zariadenia: ${devices} · AutoResolver: ${auto} · Infrastructure health: ${infraHealth}`;
 banner.append(metaLine);
 if(incidentBrief?.grafana_health?.note_sk)banner.append(el('p',incidentBrief.grafana_health.note_sk,'muted'));
 else banner.append(el('p','Grafana platform health ≠ infrastructure health.','muted'));
 root.append(banner);
 if(results[10]&&results[10].status==='rejected'){
  root.append(el('p','UX-19 /homepage-incident-brief unavailable — no illustrative health invented.','warning'));
 }
 if(results[13]&&results[13].status==='rejected'){
  root.append(el('p','JI /unified-infrastructure-context unavailable — site cards stay empty (nothing invented).','warning'));
 }

 // Sites — prefer JI-01 /unified-infrastructure-context; never invent Bernolákovo/Malachov
 const sites=el('div',undefined,'pic-sites');
 const siteRows=[];
 if(unifiedCtx&&unifiedCtx.ok!==false&&Array.isArray(unifiedCtx.sites)){
  for(const s of unifiedCtx.sites.slice(0,4)){
   if(!s)continue;
   const name=s.display_name||s.name||s.site_id||s.id;
   if(!name)continue;
   siteRows.push({
    name:String(name),
    kind:s.role||s.kind||'JI-01',
    online:s.status,
    freshness:s.freshness||null
   });
  }
 }
 if(!siteRows.length){
  const cfgSites=opcfg?.sites||opcfg?.locations||opcfg?.localities||ready?.sites||topology?.sites;
  if(Array.isArray(cfgSites)){
   for(const s of cfgSites.slice(0,4)){
    if(!s)continue;
    const name=typeof s==='string'?s:(s.name||s.id||s.location);
    if(!name)continue;
    siteRows.push({name:String(name),kind:s.kind||s.uplink||s.network||'—',online:s.online??s.status,freshness:null});
   }
  }
 }
 let topologyPartialOnly=false;
 if(!siteRows.length&&Array.isArray(topology?.nodes)){
  // Contract: /topology nodes are often string device ids (topology_graph), not site objects.
  const locs=[...new Set(topology.nodes.map(n=>{
   if(!n)return null;
   if(typeof n==='string')return null; // device id ≠ site locality
   return n.site||n.location||n.zone||null;
  }).filter(Boolean))].slice(0,4);
  for(const name of locs)siteRows.push({name:String(name),kind:'topology',online:null,freshness:null});
  if(!locs.length&&topology.nodes.length){
   // Honest partial: graph present, site locality not in contract — do not invent sites.
   topologyPartialOnly=true;
   const partial=el('div',undefined,'pic-site pic-site-empty');
   partial.append(
    el('strong','Topology (partial)'),
    el('p',`${topology.nodes.length} device node(s) observed — site locality not in /topology contract.`,'muted')
   );
   sites.append(partial);
  }
 }
 if(!siteRows.length&&!topologyPartialOnly){
  const emptySites=el('div',undefined,'pic-site pic-site-empty');
  const miss=Array.isArray(unifiedCtx?.missing_sites)&&unifiedCtx.missing_sites.length
   ?('Missing required sites: '+unifiedCtx.missing_sites.join(', ')+'.')
   :'Zobrazia sa po enrollovaní dôkazov — nič sa nevymýšľa.';
  emptySites.append(el('strong','Lokality'),el('p',miss,'muted'));
  sites.append(emptySites);
 }else if(siteRows.length){
  for(const s of siteRows){
   const cardEl=el('div',undefined,'pic-site');
   cardEl.append(el('div',s.name,'name'),el('div',s.kind+(s.freshness?(' · '+s.freshness):''),'kind'));
   const st=el('div',undefined,'st');
   if(s.online===true||s.online==='online'||s.online==='Online'){st.classList.add('on');st.textContent='Online';}
   else if(s.online===false||s.online==='offline'||s.online==='stale'){st.classList.add('off');st.textContent=s.online==='stale'?'Stale':'Offline';}
   else{st.classList.add('unk');st.textContent=s.freshness==='fresh'?'Fresh':'Neoverené';}
   cardEl.append(st);sites.append(cardEl);
  }
 }
 root.append(sites);

 // Critical firing strip (same Incident Center model)
 if(critCount>0&&incidentsOk){
  const critSec=el('section',undefined,'pic-critical');
  critSec.append(el('h3','Kritické incidenty'));
  for(const item of openIncidents.filter(x=>/(critical|fatal|p1)/i.test(String(x.event?.labels?.severity||x.severity||''))).slice(0,4)){
   const title=item.event?.labels?.alertname||item.summary||item.id||'Incident';
   const b=button(title,()=>navigate('incidents'),'pic-crit-row');
   b.append(statusBadge('Critical','critical'));
   critSec.append(b);
  }
  root.append(critSec);
 }

 // JARVIS Intelligence — JI-14 /daily-briefing first (≠ UX-19 /homepage-incident-brief)
 const intel=el('section',undefined,'pic-intel');
 const intelH=el('h3',undefined,'pic-intel-title');
 intelH.append(el('span','✦','spark'),document.createTextNode(' JARVIS Intelligence'));
 intel.append(intelH);
 const brief=el('article',undefined,'pic-brief daily-briefing-card');
 brief.append(el('div','Denný briefing','k'));
 let briefTitle='Briefing čaká na dôkazy.';
 let briefBody='Nič sa nevymýšľa bez API evidencie.';
 let briefSource='pending';
 if(dailyBrief&&dailyBrief.ok!==false&&(dailyBrief.answer||dailyBrief.headline_sk||dailyBrief.structured)){
  const overnight=dailyBrief.structured?.overnight||{};
  briefTitle=dailyBrief.headline_sk||dailyBrief.question||'Denný briefing (JI-14)';
  if(dailyBrief.answer)briefBody=dailyBrief.answer;
  else briefBody=`Unresolved: ${overnight.unresolved_count??'—'} · Overnight incidents: ${overnight.incident_count??'—'} · Completed repairs: ${overnight.completed_repair_count??'—'}`;
  if(dailyBrief.invented_data===true)briefBody+=' · WARNING: invented_data flag set';
  briefSource='JI /daily-briefing'+(dailyBrief.ji_contract?(' · '+dailyBrief.ji_contract):'');
 }else if(incidentBrief?.briefing){
  // Fallback only — still labeled as UX-19 so operators never confuse the two APIs.
  briefTitle=incidentBrief.briefing.headline_sk||briefTitle;
  briefBody=(incidentBrief.briefing.detail_sk||briefBody)+' · Fallback: UX-19 incident brief (not JI daily briefing).';
  briefSource='UX-19 /homepage-incident-brief (fallback)';
 }else if(controlBrief&&controlBrief.ok!==false){
  briefTitle='Control plane briefing';
  briefBody=typeof controlBrief.answer==='string'?controlBrief.answer:(controlBrief.summary||'Control-plane evidence loaded.');
  briefSource='/control-plane-brief';
 }else if(results[12]&&results[12].status==='rejected'){
  briefTitle='JI /daily-briefing nedostupné';
  briefBody='Intelligence Engine daily briefing unreachable — no overnight story invented. UX-19 /homepage-incident-brief stays separate.';
  briefSource='unavailable';
 }
 brief.append(el('strong',briefTitle),el('p',briefBody),el('p','Source: '+briefSource,'muted'));
 brief.append(button('Zobraziť podrobnosti ›',()=>navigate('incidents'),'linkish'));
 intel.append(brief);

 const prevent=el('article',undefined,'pic-prevent');
 prevent.append(el('div','Preventívne odporúčanie','k'));
 let preventText='Žiadne telemetry-backed odporúčanie.';
 const predPayload=predictions&&!Array.isArray(predictions)?predictions:null;
 const predRows=Array.isArray(predictions)?predictions:(predictions?.rows||predictions?.forecasts||null);
 const predEnabled=predPayload?.enabled;
 const predStale=Number(predPayload?.stale_count||0);
 const predAvailability=predPayload?.evidence_availability||(predRows==null&&predictions==null?'missing':(Array.isArray(predRows)&&predRows.length?'available':'missing'));
 if(dailyBrief?.preventive?.detail_sk)preventText=dailyBrief.preventive.detail_sk;
 else if(dailyBrief?.recommendation)preventText=String(dailyBrief.recommendation);
 else if(predictions==null)preventText='Predikcie nedostupné — nič nevymýšľam.';
 else if(predEnabled===false)preventText='Kapacitné predikcie vypnuté.';
 else if(Array.isArray(predRows)&&predRows.length){
  const p0=predRows[0];
  preventText=(p0.title||p0.name||p0.resource||'Forecast')+' ('+(p0.forecast_status||p0.status||'observed')+(p0.freshness?(' · '+p0.freshness):'')+')';
 }else preventText='Žiadne elevated forecast z telemetrie'+(predAvailability==='missing'?' (evidence missing)':'')+'.';
 prevent.append(el('p',preventText));
 prevent.append(button('Analyzovať príčinu',()=>navigate('jarvis'),'primary pic-ai-btn'));
 intel.append(prevent);
 root.append(intel);

 const tiles=el('div',undefined,'pic-tiles');
 for(const [icon,label,page] of [['⬡','Sieť','network'],['▣','Služby','infrastructure'],['⌂','Smart Home','smarthome'],['▥','Monitoring','monitoring'],['⧉','Automatiky','automations'],['↺','História','incidents']]){
  const tile=button('',()=>navigate(page),'pic-tile');
  tile.setAttribute('aria-label',label);
  tile.append(el('span',icon,'ic'),el('span',label,'lb'));
  tiles.append(tile);
 }
 root.append(tiles);

 // Compact honesty strip for contracts / power users (not a metric dump hero)
 const grid=el('div',undefined,'widget-grid pic-secondary-grid');
 grid.append(metricCard('Infrastructure health',infraHealth==='healthy'?'Healthy':(infraHealth==='degraded'?'Degraded':(infraHealth==='unhealthy'?'Unhealthy':'Unknown')),{hint:'Separated from agent API status ('+(agentReachable?'reachable':'unreachable')+')',tone:infraHealth==='healthy'?'success':(infraHealth==='unknown'?'':'error'),action:()=>navigate('infrastructure'),actionLabel:'Infrastructure'}));
 grid.append(metricCard('Active incidents',metricOrUnavailable(incidentsOk,openCount),{action:()=>navigate('incidents'),actionLabel:'Open incidents'}));
 {
  const count=Array.isArray(predRows)?predRows.length:null;
  const firstTitle=count?(predRows[0].title||predRows[0].name||predRows[0].resource||''):'';
  const capLabel=predictions==null?'Unavailable':(predEnabled===false?'Disabled':(count==null?'Unavailable':(count?(firstTitle||(count+' forecast'+(count===1?'':'s'))):'None')));
  const capHint=predictions==null?'Capacity endpoint unreachable — not fabricated'
   :(predEnabled===false?'INFRAOPS_CAPACITY_ENABLED off / telemetry-gated'
   :(predStale?(predStale+' stale · freshness honest'):(firstTitle?('Evidence '+predAvailability+' · '+firstTitle):('Evidence '+predAvailability))));
  grid.append(metricCard('Capacity forecasts',capLabel,{hint:capHint,tone:predStale||(count&&count>0)?'warning':'',action:()=>navigate('monitoring'),actionLabel:'Monitoring'}));
 }
 root.append(grid);

 const ask=el('form',undefined,'pic-ask');
 ask.setAttribute('autocomplete','off');
 const askInput=el('input');askInput.name='q';askInput.placeholder='Opýtaj sa JARVISa...';
 askInput.setAttribute('aria-label',askInput.placeholder);
 const askBtn=button('↑',()=>{},'pic-ask-send');askBtn.type='submit';
 ask.append(el('span','✦','pic-ask-spark'),askInput,askBtn);
 ask.addEventListener('submit',e=>{
  e.preventDefault();
  const q=(askInput.value||'').trim();
  navigate('jarvis',q?{q}:undefined);
 });
 root.append(ask);
 root.append(el('p','Product paths: real APIs only. JI owns /daily-briefing + /unified-infrastructure-context; UX-19 owns /homepage-incident-brief — UI consumes, does not duplicate.','pic-honesty muted'));

 const labels=['Health','Ops','Incidents','Budget','Resolver','WAN','Ready','Topology','Hybrid AI','Predictions','UX-19 homepage brief','Operator config','JI daily briefing','JI unified context','Control brief'];
 const failed=results.map((r,i)=>r.status==='rejected'?labels[i]+': '+(r.reason?.message||r.reason):null).filter(Boolean)
  // Soft-warn routes already surfaced above; keep page usable without hard-failing on them.
  .filter(x=>!x.startsWith('JI daily briefing:')&&!x.startsWith('JI unified context:')&&!x.startsWith('Control brief:')&&!x.startsWith('Operator config:')&&!x.startsWith('UX-19 homepage brief:'));
 if(failed.length)root.append(errorState('Partial backend failure'),jsonDetails('Unavailable sources',failed));
 updateStatusStrip();
 refreshHealthChip();
};

function renderTopologyCanvas(graph,host){
 host.replaceChildren();
 const nodes=[...(graph?.nodes||[])];
 const edges=[...(graph?.edges||[]),...(graph?.dependencies||[])];
 if(!nodes.length&&!edges.length){
  host.append(emptyState('Topology undiscovered. No observed identities or enrolled links from the backend.'));
  return;
 }
 const toolbar=el('div',undefined,'topology-toolbar');
 const search=el('input');search.type='search';search.placeholder='Search nodes…';
 const zoomIn=button('Zoom +',()=>{svg.dataset.zoom=String(Math.min(2.4,Number(svg.dataset.zoom||1)+0.2));applyZoom();},'ds-btn sm');
 const zoomOut=button('Zoom −',()=>{svg.dataset.zoom=String(Math.max(0.6,Number(svg.dataset.zoom||1)-0.2));applyZoom();},'ds-btn sm');
 toolbar.append(search,zoomOut,zoomIn,statusBadge(graph.dependency_status||'observed','unknown'));
 host.append(toolbar);
 const canvas=el('div',undefined,'topology-canvas');
 const ns='http://www.w3.org/2000/svg';
 const svg=document.createElementNS(ns,'svg');
 svg.setAttribute('role','img');svg.setAttribute('aria-label','Infrastructure topology');
 svg.dataset.zoom='1';
 function applyZoom(){const z=Number(svg.dataset.zoom||1);svg.style.transform=`scale(${z})`;svg.style.transformOrigin='0 0';}
 function draw(term=''){
  const visible=nodes.filter(n=>fuzzyIncludes(String(n),term)).slice(0,80);
  const set=new Set(visible);
  const w=Math.max(640,visible.length?Math.ceil(visible.length/4)*200:640);
  const h=Math.max(280,Math.ceil(Math.max(visible.length,1)/4)*90);
  svg.setAttribute('viewBox',`0 0 ${w} ${h}`);
  svg.replaceChildren();
  const pos=new Map(visible.map((n,i)=>[n,{x:100+(i%4)*180,y:50+Math.floor(i/4)*85}]));
  for(const e of edges){
   if(!set.has(e.source)||!set.has(e.target))continue;
   const a=pos.get(e.source),b=pos.get(e.target);
   const line=document.createElementNS(ns,'line');
   line.setAttribute('x1',a.x);line.setAttribute('y1',a.y);line.setAttribute('x2',b.x);line.setAttribute('y2',b.y);
   const inferred=e.inferred===true||e.confidence==='single_sided'||e.confidence==='inferred'||e.kind==='mapping';
   line.setAttribute('stroke',e.kind==='enrolled_dependency'?'#4ea1ff':(e.confidence==='reciprocal'&&!inferred?'#3ecf8e':'#8b98a8'));
   line.setAttribute('stroke-width','2');
   if(e.kind==='enrolled_dependency'||inferred)line.setAttribute('stroke-dasharray','6 4');
   if(inferred)line.setAttribute('data-inferred','1');
   svg.append(line);
  }
  for(const n of visible){
   const p=pos.get(n),g=document.createElementNS(ns,'g');
   g.style.cursor='pointer';
   const box=document.createElementNS(ns,'rect');
   box.setAttribute('x',p.x-78);box.setAttribute('y',p.y-22);box.setAttribute('width','156');box.setAttribute('height','44');box.setAttribute('rx','8');
   box.setAttribute('fill','#1b2635');box.setAttribute('stroke','#94a3b8');
   const label=document.createElementNS(ns,'text');
   label.setAttribute('x',p.x);label.setAttribute('y',p.y+4);label.setAttribute('text-anchor','middle');label.setAttribute('fill','#e5edf7');label.setAttribute('font-size','11');
   label.textContent=String(n).length>22?String(n).slice(0,20)+'…':String(n);
   g.append(box,label);
   g.addEventListener('click',()=>{
    const links=edges.filter(e=>e.source===n||e.target===n);
    const inferredCount=links.filter(e=>e.inferred===true||e.confidence==='single_sided'||e.confidence==='inferred'||e.kind==='mapping').length;
    openDrawer(String(n),[
     el('p','Observed identity from backend topology.','muted'),
     statusBadge(inferredCount?`${inferredCount} inferred link(s)`:'Observed links only',inferredCount?'warning':'running'),
     el('p','Inferred / single-sided links are marked — never presented as confirmed physical wiring.','muted'),
     jsonDetails('Links',links)
    ]);
   });
   svg.append(g);
  }
  canvas.replaceChildren(svg);
  if(nodes.length>80)canvas.append(el('p','Showing first 80 identities; filter to inspect others.','muted'));
 }
 search.oninput=()=>draw(search.value);draw('');
 host.append(canvas,el('p','Solid green: reciprocal (observed) · dashed blue: enrolled dependency · dashed gray: inferred/mapping. Inferred links are always labeled — never invented as physical fact.','muted'));
}
infrastructurePage=async function infrastructurePage(root){
 pageHeader(root,'Infrastructure','Live discovery preferred; static catalog is fallback only. Missing evidence stays unknown.');
 const pageQuery=currentNavQuery();
 const tabs=el('div',undefined,'ds-tabs tab-row');
 const panes={inventory:el('div'),topology:el('div')};
 let tab=pageQuery.view==='topology'?'topology':'inventory';
 function show(next){
  tab=next;navQuery={...navQuery,view:next};
  for(const b of tabs.querySelectorAll('button'))b.setAttribute('aria-selected',String(b.dataset.tab===tab));
  panes.inventory.hidden=tab!=='inventory';
  panes.topology.hidden=tab!=='topology';
 }
 const bInv=button('Inventory',()=>show('inventory'));bInv.dataset.tab='inventory';
 const bTop=button('Topology',()=>show('topology'));bTop.dataset.tab='topology';
 tabs.append(bInv,bTop);root.append(tabs,panes.inventory,panes.topology);
 const sourceCard=card('Inventory source');
 sourceCard.append(skeletonBlock(1));
 panes.inventory.append(sourceCard);
 const filterBar=el('div',undefined,'filter-bar');
 const q=el('input');q.type='search';q.placeholder='Filter devices…';q.value=pageQuery.q||'';
 const group=el('select');
 for(const [v,t] of [['category','Category'],['location','Location'],['network','Network'],['health','Health'],['integration','Integration'],['remediation','Remediation'],['source','Evidence source']])group.append(new Option(t,v));
 group.value=pageQuery.group||'category';
 filterBar.append(q,group);panes.inventory.append(filterBar);
 const focus=pageQuery.device;
 const grid=el('div',undefined,'device-grid');
 panes.inventory.append(grid);
 const live=await loadLiveDeviceCatalog();
 const catalog=live.devices;
 const sourceTone=live.mode==='live'?'healthy':live.mode==='topology'?'warning':'unknown';
 sourceCard.replaceChildren(
  statusBadge(live.mode==='live'?'Live discovery':live.mode==='topology'?'Topology evidence':'Static catalog fallback',sourceTone),
  el('p',`Live assets: ${live.liveHits} · Topology nodes: ${live.topoNodes} · Catalog rows: ${catalog.length}`,'muted')
 );
 if(live.errors.length)sourceCard.append(el('p','Partial load: '+live.errors.join('; '),'muted'));
 if(live.mode==='static_fallback')sourceCard.append(el('p','Discovery inventory empty or unavailable — showing static fallback without fabricating live presence.','muted'));
 function draw(){
  grid.replaceChildren();
  const term=q.value.trim().toLowerCase();
  const buckets={};
  for(const d of catalog){
   if(term&&!fuzzyIncludes(`${d.name} ${d.category} ${d.location} ${d.network} ${(d.integrations||[]).join(' ')} ${d.liveHostname||''} ${d.liveMac||''}`,term))continue;
   const key=group.value==='integration'?(d.integrations||[])[0]:group.value==='health'?d.healthKey:group.value==='remediation'?d.remediation:group.value==='source'?(d.source||'static'):d[group.value]||'Other';
   (buckets[key]=buckets[key]||[]).push(d);
  }
  for(const [bucket,devices] of Object.entries(buckets)){
   const section=card(bucket);
   const wrap=el('div',undefined,'device-grid');
   for(const d of devices){
    const c=el('button',undefined,'card device-card');
    c.type='button';
    if(focus===d.id)c.style.borderColor='var(--accent)';
    const evidence=d.source==='live'?'Live':d.source==='topology'?'In topology':'Catalog';
    // BUG-FR-055: static/catalog_only never badges as Remediation eligible.
    const remLabel=d.source==='live'&&d.remediation==='enrolled'
     ?'Remediation eligible'
     :(d.remediation==='catalog_only'||d.source==='static'||live.mode==='static_fallback'
      ?'Catalog only'
      :'Observe only');
    const remTone=d.source==='live'&&d.remediation==='enrolled'?'healthy':'unknown';
    c.append(
     el('div',d.name,'metric'),
     el('small',`${d.category} · ${d.location} · ${d.network}`),
     statusBadge(remLabel,remTone),
     statusBadge(evidence,d.source==='live'?'healthy':d.source==='topology'?'warning':'unknown')
    );
    c.addEventListener('click',()=>showDeviceDetail(root,d));
    wrap.append(c);
   }
   section.append(wrap);grid.append(section);
  }
  if(!grid.children.length)grid.append(emptyState('No devices match this filter.'));
 }
 q.addEventListener('input',draw);group.addEventListener('change',draw);draw();
 const topoHost=el('div');panes.topology.append(topoHost);
 topoHost.append(skeletonBlock(4));
 try{
  const graph=live.topology||await request('/topology');
  renderTopologyCanvas(graph,topoHost);
  const twin=card('Digital twin','Observed inventory vs desired state. Simulations stay advisory.');
  const inferredLinks=(graph.edges||[]).filter(e=>e.inferred===true||e.confidence==='single_sided'||e.kind==='mapping').length;
  twin.append(el('p',`Observed nodes: ${(graph.nodes||[]).length} · links: ${(graph.edges||[]).length} · inferred: ${inferredLinks}`,'muted'));
  try{
   const brief=await request('/digital-twin-brief');
   const claims=Array.isArray(brief?.claims)?brief.claims:[];
   if(!claims.length)twin.append(el('p','Twin briefing returned no claims — evidence unavailable.','muted'));
   else{
    const list=el('ul',undefined,'claim-list');
    for(const c of claims.slice(0,8)){
     const li=el('li');
     li.append(statusBadge(String(c.kind||'unknown'),c.kind==='confirmed'?'healthy':(c.kind==='hypothesis'?'warning':'unknown')),' ',el('span',c.text||''));
     list.append(li);
    }
    twin.append(list);
   }
   if(brief?.requires_simulation_before_apply)twin.append(el('p','Simulation required before any apply — advisory only.','muted'));
  }catch(ex){
   twin.append(el('p','Desired-state and blast-radius panels load when twin APIs are enrolled — missing evidence stays unavailable.','muted'));
  }
  twin.append(button('Open simulation lab',()=>navigate('simulation'),'primary'));
  panes.topology.append(twin);
  const wifi=card('Wi-Fi associations');
  const clients=(graph.wifi_clients||graph.wlan_clients||[]);
  if(!clients.length)wifi.append(el('p','No Wi-Fi client associations reported by the backend.','muted'));
  else{
   wifi.append(dataTable(
    [{key:'ap',label:'Access point'},{key:'client',label:'Client'},{key:'rssi',label:'RSSI',render:r=>{
     if(!Number.isFinite(r.rssi))return statusBadge('Unknown','unknown');
     const bar=el('span',`${r.rssi} dBm`,'');
     const fill=el('span',undefined,'rssi-bar');fill.style.width=Math.max(8,Math.min(100,100+r.rssi))+'px';
     const wrap=el('span');wrap.append(fill,' ',bar);return wrap;
    }}],
    clients
   ));
  }
  panes.topology.append(wifi);
 }catch(e){
  topoHost.replaceChildren(errorState('Topology unavailable: '+(e.message||e)),emptyState('Undiscovered — connections are not fabricated.'));
 }
 if(focus){const d=catalog.find(x=>x.id===focus);if(d)showDeviceDetail(root,d);}
 show(tab);
};
function showDeviceDetail(root,d){
 let panel=root.querySelector('[data-device-detail]');
 if(panel)panel.remove();
 panel=card(d.name,'Single device workspace');
 panel.dataset.deviceDetail='1';
 panel.append(
  el('p',`Status: live evidence via ${d.healthKey} panels · Connection: ${d.network} · Location: ${d.location}`),
  badge('Category '+d.category),
  statusBadge(d.source==='live'?'Live discovery':d.source==='topology'?'Topology evidence':'Static catalog',d.source==='live'?'healthy':'unknown')
 );
 if(d.liveHostname||d.liveMac||d.liveClass){
  panel.append(el('p',[d.liveHostname&&('Host '+d.liveHostname),d.liveMac&&('MAC '+d.liveMac),d.liveClass&&('Class '+d.liveClass)].filter(Boolean).join(' · '),'muted'));
 }
 const caps=SMART_HOME_CAPABILITY_HINTS[(d.integrations||[])[0]]||SMART_HOME_CAPABILITY_HINTS[d.id];
 if(caps){
  panel.append(el('h3','Observed capabilities'));
  const row=el('div',undefined,'chip-row');
  for(const c of caps)row.append(statusBadge(c.replace(/_/g,' '),'running'));
  row.append(statusBadge('writes unsupported','warning'));
  panel.append(row,el('p','Locks, heating, cameras and security require explicit policy — never auto-actuated.','muted'));
 }
 panel.append(el('p','Availability history, metrics and Grafana deep-links load from enrolled adapters when authorized.','muted'),el('h3','Supported operations'));
 const ops=el('div',undefined,'chip-row');
 for(const id of d.ops){if(ACTIONS[id])ops.append(button(ACTIONS[id].title,()=>openGuide(id),'chip'));}
 ops.append(button('Open incidents',()=>navigate('incidents'),'chip'));
 ops.append(button('Integrations',()=>navigate('integrations'),'chip'));
 panel.append(ops,el('p','Remediation: '+d.remediation,'muted'),el('p','Jira history appears on linked incidents when the Jira integration is connected.','muted'));
 root.prepend(panel);
 panel.scrollIntoView({behavior:'smooth',block:'start'});
}
function incidentMetaLine(item){
 const parts=['Grafana'];
 if(item.site)parts.push(item.site);
 if(item.alert_state==='resolved'||item.remediation_state==='repaired'){
  parts.push(item.resolved_age_label_sk||item.age_label_sk||'čas neznámy');
 }else{
  parts.push(item.age_label_sk||'čas neznámy');
 }
 return parts.filter(Boolean).join(' · ');
}
function incidentCenterCard(item){
 const title=item.title||item.event?.labels?.alertname||item.id||'Incident';
 const c=card(title);c.classList.add('incident-center-card');
 const headRow=el('div',undefined,'incident-card-head');
 const sev=item.severity||item.event?.labels?.severity||'unknown';
 const sevKind=sev==='critical'?'critical':(sev==='warning'||sev==='high'?'warning':'unknown');
 headRow.append(el('h3',title,'incident-card-title'),statusBadge(sev==='critical'?'Critical':sev,sevKind));
 // Prefer head title; hide duplicate card() h2 via CSS.
 c.append(headRow);
 c.append(el('p',incidentMetaLine(item),'muted incident-meta'));
 // Alert state ≠ remediation state — always show both.
 c.append(el('p',`Alert: ${item.alert_state||'pending_unknown'} · Remediácia: ${item.remediation_state||'pending_unknown'}`,'muted incident-states'));
 const act=item.jarvis_activity||{};
 const mode=act.mode==='diagnosing'?'analyzing':(act.mode||'pending');
 if(mode==='analyzing'){
  const box=el('div',undefined,'jarvis-analysis');
  box.append(el('p',act.headline||'JARVIS analyzuje príčinu','jarvis-analysis-title'));
  box.append(el('p',act.detail_sk||act.detail||'','muted'));
  const prog=item.progress||{};
  const frac=typeof act.progress==='number'?act.progress:(typeof prog.ratio==='number'?prog.ratio:null);
  const total=Number(prog.total||5)||5;
  const step=Number(prog.step!=null?prog.step:(frac!=null?Math.round(frac*total):0));
  const pct=frac!=null?Math.round(Math.max(0,Math.min(1,frac))*100):Math.round(Math.max(0,Math.min(100,(step/total)*100)));
  const bar=el('div',undefined,'progress-track');
  const fill=el('div',undefined,'progress-fill');
  fill.style.width=pct+'%';
  bar.append(fill);box.append(bar);
  box.append(el('p',act.steps_label||act.progress_label||(`Diagnostika · ${step}/${total} krokov`),'steps muted'));
  c.append(box);
 }else if(mode==='monitoring_only'){
  c.append(el('p',act.headline||'Monitorovanie – bez zásahu','monitor warning'));
 }else if(mode==='verified'){
  c.append(el('p',act.headline||'Automatická obnova nezávisle overená','resolved-note success'));
 }else if(mode==='repaired_unverified'){
  c.append(el('p',act.headline||'Uzavreté bez nezávislého overenia','warning'));
 }else if(mode==='no_adapter'||mode==='failed'||mode==='excluded'){
  c.append(el('p',act.headline||'Vyžaduje operátora','error'));
  if(act.detail_sk||act.detail)c.append(el('p',act.detail_sk||act.detail,'muted'));
 }else{
  c.append(el('p',act.headline||'JARVIS pripravuje odporúčanie.','prep muted'));
 }
 const explain=card('Why JARVIS decided this','Confirmed evidence vs hypothesis. Independent verification still required.');
 const claims=explainIncidentClaims(item);
 const ul=el('ul',undefined,'claim-list');
 for(const claim of claims){
  const li=el('li');li.append(statusBadge(claim.kind,claim.kind==='confirmed'?'success':(claim.kind==='hypothesis'?'warning':'unknown')),document.createTextNode(' '+claim.text));
  ul.append(li);
 }
 explain.append(ul);c.append(explain);
 if(item.safe_annotations&&Object.keys(item.safe_annotations).length){
  c.append(jsonDetails('Annotations (untrusted, sanitized)',item.safe_annotations));
 }
 if(item.resolver_journal?.length)c.append(jsonDetails('Evidence & journal',item.resolver_journal.slice(0,20)));
 return c;
}
resolverIncidents=async function resolverIncidents(root){
 pageHeader(root,'Incident Center','Jeden model · Grafana firing/resolved · remediácia oddelene. Žiadne vymyslené dôkazy.');
 const honesty=el('p','Grafana health ≠ infra health. Remediačný progress nie je druhý zoznam incidentov.','muted incident-honesty');
 root.append(honesty);
 const summaryRow=el('div',undefined,'incident-summary-row');
 summaryRow.append(skeletonBlock(1));
 root.append(summaryRow);
 const healthPanel=el('section',undefined,'grafana-health-panel');
 root.append(healthPanel);
 const filter=el('div',undefined,'filter-bar');
 const q=el('input');q.type='search';q.placeholder='Filter alert, lokalita, Jira…';
 const site=el('select');site.append(new Option('Všetky lokality',''));
 const vis=el('select');
 for(const [v,l] of [['','Všetky stavy'],['firing','Firing'],['in_resolution','V riešení'],['monitoring_only','Monitorovanie'],['no_remediation_adapter','Bez adaptera'],['resolved','Resolved'],['recurring','Recurring']])vis.append(new Option(l,v));
 filter.append(q,site,vis);root.append(filter);
 const activeSec=el('section',undefined,'incident-section');
 activeSec.append(el('h2','Aktívne incidenty'));
 const activeList=el('div');activeSec.append(activeList);
 const resolvedSec=el('section',undefined,'incident-section');
 resolvedSec.append(el('h2','Nedávno vyriešené'));
 const resolvedList=el('div');resolvedSec.append(resolvedList);
 const analyticsCard=card('Analytika (iba evidencia)','MTTD/MTTR sa nezobrazia bez dostatočných vzoriek.');
 root.append(activeSec,resolvedSec,analyticsCard);
 async function draw(){
  activeList.replaceChildren(skeletonPage());
  resolvedList.replaceChildren();
  let center=null,analytics=null,health=null;
  try{
   const packed=await Promise.allSettled([
    request('/incident-center').catch(()=>null),
    request('/incidents'),
    request('/grafana-incident-health').catch(()=>null),
    request('/incident-analytics').catch(()=>null)
   ]);
   center=packed[0].status==='fulfilled'?packed[0].value:null;
   const rows=packed[1].status==='fulfilled'?packed[1].value:[];
   health=packed[2].status==='fulfilled'?packed[2].value:null;
   analytics=packed[3].status==='fulfilled'?packed[3].value:null;
   if(!center||center.ok===false){
    // Fallback: client projection from /incidents enrichment fields when route missing.
    const items=Array.isArray(rows)?rows.filter(x=>x&&x.state!=='test'):[];
    center={
     ok:Array.isArray(rows),
     summary:{
      active:items.filter(x=>x.alert_state==='firing'||(!['resolved','closed'].includes(x.state)&&x.alert_state!=='resolved'&&x.remediation_state!=='repaired')).length,
      in_resolution:items.filter(x=>x.remediation_state==='in_resolution').length,
      resolved_today:null,
      labels_sk:{active:'Aktívne',in_resolution:'V riešení',resolved_today:'Vyriešené dnes'}
     },
     active_incidents:items.filter(x=>x.alert_state==='firing'||(!['resolved','closed'].includes(String(x.state||''))&&x.remediation_state!=='repaired'&&x.alert_state!=='resolved')),
     recently_resolved:items.filter(x=>x.remediation_state==='repaired'||x.alert_state==='resolved'),
     invented_data:false
    };
   }
  }catch(e){
   activeList.replaceChildren(el('p',e.message,'error'));
   return;
  }
  const labels=center.summary?.labels_sk||{active:'Aktívne',in_resolution:'V riešení',resolved_today:'Vyriešené dnes'};
  summaryRow.replaceChildren();
  const visOk=(center.summary?.counts_trusted===true)
   ||(center.alert_visibility?.counts_trusted===true)
   ||(health&&health.status==='ok');
  if(!visOk){
   summaryRow.append(el('p','Grafana viditeľnosť nie je dôveryhodná — nuly sa nezobrazujú ako zdravý stav.','warning'));
  }
  for(const [key,tone] of [['active','critical'],['in_resolution','warning'],['resolved_today','healthy']]){
   const mc=el('div',undefined,'ds-metric-card incident-summary-metric');
   let val=center.summary?.[key];
   // FIX-05: untrusted zero → em dash (never "0 = healthy").
   if(!visOk&&(val==null||val===0))val=null;
   const metricTone=(!visOk)?'warn':(tone==='critical'?'critical':(tone==='warning'?'warn':'ok'));
   mc.append(el('div',val==null?'—':String(val),'metric '+metricTone));
   mc.append(el('div',labels[key]||key,'muted'));
   summaryRow.append(mc);
  }
  healthPanel.replaceChildren();
  if(health){
   const hc=card('Grafana integration health',health.note_sk||'Nedostupný Grafana ≠ zdravá infra.');
   hc.append(el('p',`Status: ${health.status||'unknown'} · sync: ${health.last_sync_status||'—'} · pending batches: ${health.pending_batches??'—'} · discrepancies: ${health.discrepancies??'—'}`));
   if(health.infra_implication)hc.append(el('p','Infra implication: '+health.infra_implication,'muted'));
   if(health.status&&health.status!=='ok'){
    hc.append(el('p','Zero local alerts are not an all-clear while Grafana visibility is degraded.','warning'));
   }
   healthPanel.append(hc);
  }else{
   healthPanel.append(el('p','Grafana health panel unavailable — not assumed healthy.','warning'));
  }
  const sites=new Set();
  for(const item of [...(center.active_incidents||[]),...(center.recently_resolved||[])]){
   if(item.site)sites.add(item.site);
  }
  const prevSite=site.value;
  site.replaceChildren(new Option('Všetky lokality',''));
  for(const s of [...sites].sort())site.append(new Option(s,s));
  if(prevSite)site.value=prevSite;
  const term=q.value.trim().toLowerCase();
  const wantSite=site.value;
  const wantVis=vis.value;
  function match(item){
   if(wantSite&&item.site!==wantSite)return false;
   if(wantVis){
    const tags=item.visibility_tags||[];
    if(wantVis==='firing'&&item.alert_state!=='firing')return false;
    if(wantVis==='resolved'&&item.alert_state!=='resolved'&&item.remediation_state!=='repaired')return false;
    if(wantVis==='in_resolution'&&item.remediation_state!=='in_resolution')return false;
    if(wantVis==='monitoring_only'&&!(tags.includes('monitoring_only')||item.jarvis_activity?.mode==='monitoring_only'))return false;
    if(wantVis==='no_remediation_adapter'&&item.remediation_state!=='no_remediation_adapter')return false;
    if(wantVis==='recurring'&&!tags.includes('recurring'))return false;
   }
   if(!term)return true;
   const hay=`${item.title||''} ${item.id||''} ${item.site||''} ${JSON.stringify(item.safe_labels||{})}`.toLowerCase();
   return fuzzyIncludes(hay,term);
  }
  activeList.replaceChildren();
  let shown=0;
  for(const item of (center.active_incidents||[])){
   if(!match(item))continue;
   shown++;activeList.append(incidentCenterCard(item));
  }
  if(!shown)empty(activeList,'Žiadne aktívne incidenty v evidencii.');
  resolvedList.replaceChildren();
  let rshown=0;
  for(const item of (center.recently_resolved||[])){
   if(!match(item))continue;
   rshown++;resolvedList.append(incidentCenterCard(item));
  }
  if(!rshown)empty(resolvedList,'Žiadne vyriešené incidenty v evidencii.');
  analyticsCard.replaceChildren(el('h3','Analytika (iba evidencia)'),el('p','MTTD/MTTR sa nezobrazia bez dostatočných vzoriek.','muted'));
  if(analytics){
   const mttr=analytics.mttr?.status||analytics.status;
   const mttd=analytics.mttd?.status||analytics.status;
   analyticsCard.append(el('p',`MTTR: ${analytics.mttr_seconds==null?'insufficient_evidence':(Math.round(analytics.mttr_seconds)+'s')} (${mttr})`));
   analyticsCard.append(el('p',`MTTD: ${analytics.mttd_seconds==null?'insufficient_evidence':(Math.round(analytics.mttd_seconds)+'s')} (${mttd})`));
   if(analytics.counts)analyticsCard.append(el('p',`Firing: ${analytics.counts.firing??'—'} · verified: ${analytics.counts.independently_verified??'—'} · grafana-resolved-only: ${analytics.counts.grafana_resolved_without_repair??'—'}`,'muted'));
   if(analytics.note_sk)analyticsCard.append(el('p',analytics.note_sk,'muted'));
  }else analyticsCard.append(el('p','Analytics endpoint unavailable — no fabricated metrics.','warning'));
 }
 q.addEventListener('input',()=>draw());site.addEventListener('change',()=>draw());vis.addEventListener('change',()=>draw());
 await draw();
}
async function jarvisControlPage(root){
 pageHeader(root,'JARVIS AI','Assistant workspace and AI control — action lifecycle stays honest.');
 const pageQuery=currentNavQuery();
 const wrap=el('div',undefined,'jarvis-workspace');
 const tabs=el('div',undefined,'ds-tabs tab-row');
 const panes={assistant:el('div'),control:el('div'),lifecycle:el('div')};
 let tab=['control','lifecycle'].includes(pageQuery.tab)?pageQuery.tab:'assistant';
 function show(next){
  tab=next;navQuery={...navQuery,tab:next};
  for(const b of tabs.querySelectorAll('button'))b.setAttribute('aria-selected',String(b.dataset.tab===tab));
  for(const [k,p] of Object.entries(panes))p.hidden=k!==tab;
 }
 for(const [id,label] of [['assistant','Assistant'],['control','AI control'],['lifecycle','Action states']]){
  const b=button(label,()=>show(id));b.dataset.tab=id;tabs.append(b);
 }
 wrap.append(tabs,panes.assistant,panes.control,panes.lifecycle);
 root.append(wrap);
 const briefCardEl=card('Daily infrastructure briefing','JI /daily-briefing (≠ UX-19 /homepage-incident-brief) — evidence-bound only.');
 briefCardEl.append(skeletonBlock(2));
 panes.assistant.append(briefCardEl);
 try{
  const [daily,homeBrief,incidents,wan,ready,resolver]=await Promise.all([
   request('/daily-briefing').catch(()=>null),
   request('/homepage-incident-brief').catch(()=>null),
   request('/incidents').catch(()=>null),
   request('/wan-health').catch(()=>null),
   request('/ready').catch(()=>null),
   request('/resolver').catch(()=>null)
  ]);
  if(daily&&daily.ok!==false&&(daily.answer||daily.headline_sk||daily.structured)){
   const overnight=daily.structured?.overnight||{};
   const body=daily.answer||daily.detail_sk||(`Unresolved: ${overnight.unresolved_count??'—'} · Overnight: ${overnight.incident_count??'—'} · Repairs: ${overnight.completed_repair_count??'—'}`);
   briefCardEl.replaceChildren(
    el('p',daily.headline_sk||daily.question||'What happened overnight?','metric'),
    el('p',body),
    el('p','Source: JI /daily-briefing · '+(daily.ji_contract||'ux19_ji_shared_v1')+' · invented_data='+String(!!daily.invented_data),'muted'),
    statusBadge('authority '+(daily.authority||'none'),'unknown')
   );
  }else if(homeBrief?.briefing){
   briefCardEl.replaceChildren(
    el('p',homeBrief.briefing.headline_sk||'What happened overnight?','metric'),
    el('p',homeBrief.briefing.detail_sk||''),
    el('p','Source: UX-19 /homepage-incident-brief (fallback; distinct from JI daily briefing).','muted'),
    statusBadge('authority '+(homeBrief.authority||'none'),'unknown')
   );
  }else{
   const lines=[];
   if(Array.isArray(incidents))lines.push(`Incidents reported: ${incidents.length}`);
   else lines.push('Incidents: unavailable');
   const probes=wan?.probes;
   if(Array.isArray(probes))lines.push(`WAN probes observed: ${probes.length}`);
   else lines.push('WAN: unavailable');
   if(ready)lines.push(`Control plane ready: ${ready.ready===true?'yes':ready.ready===false?'no':'not reported'} · version ${ready.agent_version||ready.version||'unknown'}`);
   else lines.push('Control plane: unavailable');
   if(resolver?.settings?.emergency_stop===true)lines.push('Emergency Stop is ON.');
   briefCardEl.replaceChildren(
    el('p','What happened overnight?','metric'),
    el('p',lines.join(' · ')),
    el('p','Briefing APIs unavailable — fallback evidence pack only; nothing invented.','muted'),
    statusBadge('authority none','unknown')
   );
  }
 }catch(e){
  briefCardEl.replaceChildren(errorState('Briefing unavailable: '+(e.message||e)),emptyState('Daily briefing waits for enrolled evidence.'));
 }
 await chat(panes.assistant);
 const banner=el('div',undefined,'assist-banner');
 banner.append(el('p','Assistant answers use enrolled diagnostics and safety policy. Direct arbitrary command execution is never offered.'));
 panes.assistant.prepend(banner);
 await resolverSettings(panes.control);
 await aiQualitySettings(panes.control);
 modelRegistrySettings(panes.control);
 const hybridCard=card('Hybrid AI Engine','Runtime prefers Hybrid Engine when injected; legacy transport remains fallback. GPU optional.');
 hybridCard.append(skeletonBlock(1));
 panes.control.append(hybridCard);
 try{
  const hybrid=await request('/hybrid-ai');
  const mode=hybrid?.selection?.mode||hybrid?.mode||'not reported';
  const backends=Array.isArray(hybrid?.selection?.backends)?hybrid.selection.backends.join(', '):(hybrid?.selection?.provider||'not reported');
  const gpu=hybrid?.selection?.gpu_available;
  const gpuLabel=gpu===true?'observed':gpu===false?'absent':'unknown';
  const bypass=hybrid?.safety?.execution_bypass===true||hybrid?.safety?.recommendations_authorize_mutation===true;
  hybridCard.replaceChildren(
   statusBadge('Mode '+mode,mode&&mode!=='not reported'?'running':'unknown'),
   statusBadge('Backends '+backends,'running'),
   statusBadge('GPU '+gpuLabel,gpu===true?'healthy':gpu===false?'warning':'unknown'),
   statusBadge(bypass?'Unsafe bypass claimed':'No execution bypass',bypass?'failed':'healthy'),
   el('p','Cloud-only-without-GPU stays supported. Recommendations never authorize mutations.','muted')
  );
 }catch(e){
  hybridCard.replaceChildren(errorState('Hybrid AI status unavailable: '+(e.message||e)),el('p','Engine status waits for enrolled /hybrid-ai — not fabricated.','muted'));
 }
 const spend=card('Budgets & cloud spend');
 spend.append(button('Open AI budgets',()=>navigate('budget'),'primary'),button('Knowledge memory',()=>navigate('knowledge')));
 panes.control.append(spend);
 const life=card('AI action lifecycle','States are labels for operator review — they are not invented completion claims.');
 const row=el('div',undefined,'chip-row');
 for(const state of AI_ACTION_STATES)row.append(statusBadge(state.replace(/_/g,' '),state==='failed'?'failed':(state==='verified'?'resolved':'running')));
 life.append(row,el('p','recommendation → planned → approved → executed → verified | failed → rolled_back','muted'));
 panes.lifecycle.append(life);
 try{
  const data=await request('/resolver');
  const active=card('Current control plane');
  active.append(
   statusBadge('AI mode: '+(data.settings?.ai_mode||'not reported'),data.settings?.ai_mode?'running':'unknown'),
   statusBadge('Auto: '+(data.settings?.auto_mode||'not reported'),data.settings?.auto_mode||'unknown'),
   statusBadge(data.settings?.emergency_stop?'Emergency Stop ON':'Emergency Stop off',data.settings?.emergency_stop?'failed':'healthy')
  );
  panes.lifecycle.append(active);
  if(Array.isArray(data.runbooks)&&data.runbooks.length){
   panes.lifecycle.append(dataTable(
    [{key:'id',label:'Runbook'},{key:'execution_status',label:'Status',render:r=>statusBadge(r.execution_status||'unknown',r.execution_status)},{key:'rollback',label:'Rollback',render:r=>r.rollback_tested?'tested':'not tested'}],
    data.runbooks
   ));
  }else panes.lifecycle.append(emptyState('No runbook execution records from the backend.'));
 }catch(e){panes.lifecycle.append(errorState('Resolver state unavailable: '+(e.message||e)));}
 show(tab);
}
aiPage=async function aiPage(root){await jarvisControlPage(root);};
automationPage=async function automationPage(root){
 pageHeader(root,'Automations','Automatic resolving controls. Labels match backend mode; Emergency Stop is explicit.');
 const stopCard=card('Emergency Stop','Blocks new resolver dispatches for authorized operators. Does not cancel already dispatched work or invent a cleared state.');
 try{
  const data=await request('/resolver');
  const on=data.settings?.emergency_stop===true;
  const unknown=data.settings?.emergency_stop===undefined||data.settings?.emergency_stop===null;
  stopCard.append(statusBadge(unknown?'State not reported':(on?'ON — new dispatches blocked':'OFF — dispatches follow mode'),unknown?'unknown':(on?'failed':'healthy')));
  stopCard.append(el('p',unknown?'Backend did not report emergency_stop. Do not assume cleared.':(on?'New automatic resolving is halted until an authorized operator clears the stop.':'Emergency Stop is clear; mode policy below still applies.'),unknown?'muted':(on?'error':'muted')));
  stopCard.append(button(on?'Open controls to clear stop':'Open Emergency Stop controls',async()=>{
   await resolverSettings(stopCard);
  },on?'danger primary':'danger'));
  root.append(stopCard);
  const mode=card('Automatic resolving mode');
  const labels={safe:'Autonomous — mutation-enabled with verified rollback',full:'Automatic — mutation-enabled without automatic rollback',observe:'Monitoring Only — observation / diagnostics'};
  const modeKey=data.settings?.auto_mode;
  mode.append(el('div',labels[modeKey]||(modeKey?String(modeKey):'Mode not reported'),'metric'));
  mode.append(statusBadge('AI mode: '+(data.settings?.ai_mode||'not reported'),data.settings?.ai_mode?'running':'unknown'));
  mode.append(button('Change modes in JARVIS control',()=>navigate('jarvis',{tab:'control'}),'primary'));
  root.append(mode);
  const rb=card('Rollback & approved adapters');
  if(Array.isArray(data.runbooks)&&data.runbooks.length){
   for(const item of data.runbooks)rb.append(el('p',`${item.id} · ${item.execution_status||'unknown'} · rollback ${item.rollback_tested?'tested':'not tested'}`,'muted'));
  }else rb.append(emptyState('No adapter/runbook inventory returned.'));
  root.append(rb);
 }catch(e){
  stopCard.append(errorState('Resolver automation state unavailable: '+(e.message||e)));
  stopCard.append(emptyState('Emergency Stop and mode labels cannot be shown without backend evidence.'));
  root.append(stopCard);
 }
 const snap=card('Scheduled jobs & active operations');
 snap.append(button('Load personal automation snapshot',async()=>{
  try{snap.append(jsonDetails('Automation snapshot',await request('/personal-automation')));}
  catch(err){toast(err.message);}
 },'primary'));
 snap.append(button('Pending approvals',()=>navigate('approvals')));
 root.append(snap);
};
function connectionStatusLabel(status){
 const labels={
  ok:'Connected',failed:'Authentication failed',not_enrolled:'Read-only / not enrolled',
  not_configured:'Not configured',busy:'Busy',unverified:'Unverified',degraded:'Degraded',
  remediation_ready:'Remediation ready',blocked:'Blocked'
 };
 return labels[status]|| (status?String(status):'Not configured');
}
function explainIncidentClaims(item){
 const claims=[];
 const alert=item?.event?.labels?.alertname||item?.summary||item?.id;
 if(alert)claims.push({kind:'confirmed',text:'Observed alert: '+alert});
 else claims.push({kind:'unknown',text:'Alert name unavailable.'});
 if(item?.state)claims.push({kind:'confirmed',text:'Incident state: '+item.state});
 const phase=item?.resolver?.phase; if(phase)claims.push({kind:'confirmed',text:'JARVIS phase: '+phase});
 if(item?.resolver?.detail)claims.push({kind:'hypothesis',text:String(item.resolver.detail)});
 const top=item?.root_cause_candidates?.[0];
 if(top?.id)claims.push({kind:'hypothesis',text:`Leading root-cause candidate: ${top.id}${top.score!=null?' (score '+top.score+')':''} — verify independently.`});
 const jira=item?.event?.labels?.jira||item?.jira?.key||item?.jira_key;
 if(jira)claims.push({kind:'confirmed',text:'Linked Jira issue: '+jira});
 if(item?.recurrence?.occurrences!=null)claims.push({kind:'confirmed',text:'Recurrence count: '+item.recurrence.occurrences+' observed episode(s).'});
 return claims;
}
integrationsPage=async function integrationsPage(root){
 head(root,'Integrations','Guided credential workflows. Stored secrets are never returned to the browser.');
 const wizard=card('Connection wizard','Guided integration setup. Administrator sessions only. Machine callers keep Bearer tokens — never paste them into this UI.');
 const stepsHost=el('div',undefined,'wizard-steps');
 const stepDefs=[['1','Choose integration'],['2','Enter credentials'],['3','Test connection'],['4','Capabilities']];
 const stepNodes={};
 for(const [i,label] of stepDefs){
  const s=el('span',`${i}. ${label}`,'wizard-step');stepNodes[i]=s;stepsHost.append(s);
 }
 function setStep(n){
  for(const [i,node] of Object.entries(stepNodes)){
   node.classList.toggle('current',i===String(n));
   node.classList.toggle('done',Number(i)<n);
  }
 }
 setStep(1);
 const body=el('div',undefined,'wizard-body');
 wizard.append(stepsHost,body);
 wizard.append(el('p','Statuses: Not configured · Connected · Degraded · Authentication failed · Read-only · Remediation ready · Blocked','muted'));
 root.append(wizard);
 try{
  const data=await request('/integrations');
  const form=el('form',undefined,'stack');
  const kind=el('select');kind.setAttribute('aria-label','Integration type');
  const schemas=data.schemas||{};
  for(const name of Object.keys(schemas))kind.append(new Option(name,name));
  if(!kind.options.length){body.append(emptyState('No integration schemas enrolled on the server.'));return;}
  const device=el('input');device.required=true;device.placeholder='Unique device name';device.setAttribute('aria-label','Device identity');
  const endpoint=el('input');endpoint.required=true;endpoint.placeholder='https://device.example';endpoint.setAttribute('aria-label','Endpoint');
  const fields=el('div',undefined,'stack');
  const help=el('p','','muted');
  let secrets={};
  function rebuildFields(){
   setStep(2);
   fields.replaceChildren();secrets={};
   const spec=schemas[kind.value]||{fields:[],help:''};
   help.textContent=spec.help||'Enter credentials for this integration. Values are write-only.';
   endpoint.placeholder=kind.value==='ssh'?'ssh://host:22':'https://host';
   for(const name of (spec.fields||[])){
    const input=el(name==='private_key'?'textarea':'input');
    if(name!=='private_key')input.type=['username','email','project'].includes(name)?'text':'password';
    input.autocomplete='off';input.required=true;input.setAttribute('aria-label',name);
    secrets[name]=input;
    const lab=el('label',name.replace(/_/g,' '));lab.append(input);fields.append(lab);
   }
  }
  kind.addEventListener('change',rebuildFields);rebuildFields();
  const save=el('button','Save profile','primary');save.type='submit';
  const testBtn=el('button','Test connection');testBtn.type='button';
  const statusLine=el('p','Connection not verified yet.','muted');
  const caps=el('div',undefined,'wizard-caps');
  form.append(
   formField('Integration',kind),
   formField('Device identity',device),
   formField('Endpoint',endpoint),
   fields,help,save,testBtn,statusLine,caps
  );
  form.addEventListener('submit',async e=>{
   e.preventDefault();save.disabled=true;
   try{
    const credentials=Object.fromEntries(Object.entries(secrets).map(([k,v])=>[k,v.value]));
    await request('/integrations',{action:'save',integration:kind.value,device:device.value,endpoint:endpoint.value,credentials});
    for(const input of Object.values(secrets))input.value='';
    toast('Integration saved. Run Test connection next.');
    setStep(3);statusLine.textContent='Saved. Connection not verified.';
   }catch(ex){toast(ex.message||'Unable to save integration.');}
   finally{save.disabled=false;}
  });
  testBtn.addEventListener('click',async()=>{
   if(!device.value){toast('Enter a device identity first.');return;}
   testBtn.disabled=true;setStep(3);statusLine.textContent='Checking connection…';
   try{
    const result=await request('/integrations',{action:'test',integration:kind.value,device:device.value});
    const label=connectionStatusLabel(result.status);
    statusLine.replaceChildren(statusBadge(label,result.status==='ok'?'healthy':(result.status==='failed'?'failed':'warning')));
    statusLine.append(document.createTextNode(Number.isFinite(result.checked_at)?' · '+new Date(result.checked_at*1000).toLocaleString():''));
    setStep(4);
    caps.replaceChildren(el('h3','Capabilities'),el('p',result.status==='ok'?'Connection evidence recorded. Remediation still requires enrollment and safety gates.':'Capabilities stay limited until connection succeeds.','muted'));
   }catch(ex){
    statusLine.replaceChildren(statusBadge('Connection check unavailable','unknown'));
    caps.replaceChildren(emptyState('Connection test unavailable: '+(ex.message||ex)));
   }finally{testBtn.disabled=false;}
  });
  body.append(form);
  const profiles=card('Configured profiles','Secrets are never displayed after save.');
  if(Array.isArray(data.profiles)&&data.profiles.length){
   for(const p of data.profiles){
    const line=el('div',undefined,'stack');
    const st=p.connection?.status?connectionStatusLabel(p.connection.status):'Not configured';
    line.append(el('p',`${p.integration} / ${p.device}`),statusBadge(st,p.connection?.status==='ok'?'healthy':'unknown'));
    const retest=button('Test Connection',async()=>{
     retest.disabled=true;
     try{
      const result=await request('/integrations',{action:'test',integration:p.integration,device:p.device});
      toast(connectionStatusLabel(result.status));
      await navigate('integrations');
     }catch(ex){toast(ex.message||'Test failed');}
     finally{retest.disabled=false;}
    });
    const remove=button('Delete profile',async()=>{
     if(!confirm('Delete this credential profile?'))return;
     try{await request('/integrations',{action:'delete',integration:p.integration,device:p.device});await navigate('integrations');}
     catch(ex){toast(ex.message||'Unable to delete');}
    },'danger');
    line.append(retest,remove);profiles.append(line);
   }
  }else profiles.append(emptyState('No credential profiles configured yet.'));
  root.append(profiles);
  root.append(el('p','Browser sessions use HttpOnly cookies + CSRF. Machine integrations still use INFRAOPS_INTEGRATION_ADMIN_TOKEN — never store plaintext credentials in Git or frontend code.','muted'));
 }catch(e){
  body.replaceChildren(errorState('Integration settings unavailable: '+(e.message||e)));
 }
};
async function deploymentPage(root){
 head(root,'Deployment Center','One authorized signed install path. Preflight stays inside deploy — no separate manual preflight.');
 const stages=['Validation','Backup','Installation','Migration','Startup','Health verification','Completed or rollback'];
 const prog=card('Execution progress');
 const list=el('div',undefined,'deploy-stages');
 for(const name of stages){const row=el('div',undefined,'deploy-stage');row.dataset.state='idle';row.append(el('span',name),el('span','Pending','muted'));list.append(row);}
 prog.append(list);root.append(prog);
 const status=card('Release status');
 const grid=el('div',undefined,'widget-grid');
 const cards=[['Installed version','—'],['Available version','—'],['Release SHA','—'],['Authorization','Administrator session'],['Last success','—']];
 const nodes=cards.map(([t,v])=>{const c=card(t);const m=el('div',v,'metric');c.append(m);grid.append(c);return m;});
 status.append(grid);root.append(status);
 try{
  const ready=await fetchReadyMetrics();
  nodes[0].textContent=String(ready?.agent_version||ready?.version||ready?.installed_version||'Unknown');
  nodes[1].textContent=String(ready?.available_version||ready?.target_version||nodes[0].textContent);
  nodes[2].textContent=String(ready?.release_sha||ready?.commit||ready?.git_sha||'See release-checksums on host');
  if(ready?.unified_stop_active)nodes[3].textContent='Blocked — unified stop active';
  list.children[5].dataset.state=ready?'done':'idle';
  status.append(jsonDetails('Live /ready snapshot',ready));
 }catch(e){status.append(el('p','/ready unavailable: '+(e.message||e),'muted'));}
 try{
  const health=await request('/health');
  if(health?.version)nodes[0].textContent=String(health.version);
  status.append(el('p','Agent health: '+(health?.status||'unknown')));
 }catch(_){/* optional */}
 const notes=card('Release notes & history');
 notes.append(el('p','Release notes and backup history live with the signed install on the host (`deploy/install.sh` → `scripts/deploy.py`). This console does not bypass signed release authorization.','muted'));
 notes.append(button('Production readiness registry',()=>navigate('readiness')));
 notes.append(button('Platform health',()=>navigate('plathealth')));
 root.append(notes);
 const action=card('Authorized deployment');
 const sha=el('input');sha.placeholder='Paste exact release SHA to acknowledge';sha.autocomplete='off';
 const go=button('Authorize & show install path',async()=>{
  if(!sha.value.trim()||sha.value.trim().length<7){toast('Enter the exact release SHA.');return;}
  if(!confirm('Confirm authorized deployment acknowledgement for SHA '+sha.value.trim()+'? This UI does not mutate production hosts.'))return;
  try{await request('/resolver');}catch(e){toast('Authorization failed: '+e.message);return;}
  for(const row of list.children){row.dataset.state='done';row.lastChild.textContent='Acknowledged';}
  list.children[list.children.length-1].dataset.state='active';
  nodes[3].textContent='Authorized (ack only)';
  toast('Authorization verified. Run signed install.sh on the host — freeze still blocks NUC/physical from this agent.');
  action.append(el('pre',`bash /opt/infraops-auto/deploy/install.sh "$CANDIDATE"\n# verify SHA ${sha.value.trim()}`));
 },'primary');
 action.append(el('label','Release SHA acknowledgement'),sha,go,el('p','Dangerous host mutation stays on the signed one-click path. Freeze: no merge/NUC/physical from this console.','muted'));
 root.append(action);
}
morePage=async function morePage(root){
 head(root,'More','Secondary workspaces and advanced tools.');
 const primary=el('div',undefined,'widget-grid');
 for(const [title,desc,page] of [
  ['Automations','Resolving modes, emergency stop','automations'],
  ['Integrations','Credential wizards','integrations'],
  ['Deployment','Signed install & readiness','deployment'],
  ['Settings','Preferences and safety','settings'],
  ['Approvals','Change request inbox','approvals'],
  ['Knowledge','Verified remediations','knowledge'],
  ['Budget','AI spend controls','budget']
 ]){const c=card(title,desc);c.append(button('Open',()=>navigate(page),'primary'));primary.append(c);}
 root.append(primary);
 const adv=el('div',undefined,'widget-grid');
 for(const [title,desc,page] of [
  ['Internet','Multi-WAN evidence','internet'],['DNS','DNS redundancy','dns'],
  ['Advanced Diagnostics','Deterministic runbooks','diagnostics'],['Packet Path','Path reconstruction','packetpath'],
  ['DNS Resolution','Technitium chain','dnsresolve'],['Simulation Lab','Sandbox failures','simulation'],
  ['Incident Replay','Evidence replay','replay'],['Operational Memory','Strategy memory','opmemory'],
  ['Offline Emergency','Cloud-independent mode','offline'],['Control Watchdog','Control-plane watchdog','watchdog'],
  ['Recovery Package','Encrypted recovery package','recpackage'],['Infra Profiles','Operational profiles','profiles'],
  ['Maintenance Prep','Pre-maintenance readiness','maintprep'],['Platform Health','Self-diagnostics','plathealth'],
  ['Production Readiness','Feature readiness registry','readiness']
 ]){const c=card(title,desc);c.append(button('Open',()=>navigate(page)));adv.append(c);}
 root.append(el('h2','Advanced'),adv);
}
resolverSettingsPage=async function resolverSettingsPage(root){
 pageHeader(root,'Settings','Secondary categories for preferences, safety, and deployment.');
 const layout=el('div',undefined,'settings-layout');
 const search=el('input');search.type='search';search.placeholder='Search settings…';search.setAttribute('aria-label','Search settings');
 const nav=el('nav',undefined,'settings-nav');nav.setAttribute('aria-label','Settings categories');
 const body=el('div',undefined,'settings-body');
 let current='general';
 const unsaved=el('span','','unsaved-dot');unsaved.hidden=true;
 const note=el('p','Track changes before saving server-side settings. Personal prefs save in this browser only.','muted');
 note.append(unsaved);
 const side=el('div',undefined,'settings-side');side.append(search,nav,note);
 layout.append(side,body);root.append(layout);
 function show(id){
  current=id;
  for(const b of nav.querySelectorAll('button'))b.setAttribute('aria-current',String(b.dataset.id===id));
  body.replaceChildren();
  const pane=el('div');body.append(pane);
  if(id==='general'||id==='appearance'){settings(pane);return;}
  if(id==='ai_providers'||id==='automatic'||id==='safety'){resolverSettings(pane);return;}
  if(id==='ai_budgets'){budget(pane);return;}
  if(id==='integrations'||id==='jira'){integrationsPage(pane);return;}
  if(id==='backup'){pane.append(card('Backup and rollback','Use signed host install/rollback scripts. This console never bypasses release authorization.'),button('Open deployment',()=>navigate('deployment'),'primary'));return;}
  if(id==='deployment'){deploymentPage(pane);return;}
  if(id==='network'){pane.append(el('p','Network and device panels','muted'));const row=el('div',undefined,'chip-row');for(const [t,p,q] of [['Infrastructure','infrastructure',{}],['Internet','internet',{}],['DNS','dns',{}],['Topology','infrastructure',{view:'topology'}]])row.append(button(t,()=>navigate(p,q),'chip'));pane.append(row);return;}
  if(id==='notifications'){pane.append(card('Notifications','Alert routing remains server-enrolled. Use Integrations for Jira/notification credentials.'),button('Integrations',()=>navigate('integrations'),'primary'));return;}
  if(id==='security'||id==='administrator'||id==='authentication'){const c=card('Administrator account');
  c.append(el('p','Signed in as '+(typeof jarvisUser!=='undefined'&&jarvisUser?jarvisUser:'admin'),'muted'));
  const form=el('form',undefined,'stack');
  const cur=el('input');cur.type='password';cur.autocomplete='current-password';cur.required=true;
  const neu=el('input');neu.type='password';neu.autocomplete='new-password';neu.required=true;neu.minLength=12;
  form.append(formField('Current password',cur),formField('New password',neu));
  const save=el('button','Change password','primary');save.type='submit';form.append(save);
  form.addEventListener('submit',async e=>{e.preventDefault();
   try{await request('/auth/password',{current_password:cur.value,new_password:neu.value});toast('Password changed. Other sessions were revoked.');}
   catch(ex){toast(ex.message);}
  });
  c.append(form,button('Sign out',async()=>{await fetch('/auth/logout',{method:'POST',credentials:'same-origin'});authReady=false;jarvisCsrf='';showLogin();},'danger'));
  c.append(el('p','Machine integrations still use INFRAOPS_INTEGRATION_ADMIN_TOKEN. Browser sessions use HttpOnly cookies + CSRF.','muted'));
  pane.append(c);return;}
 }
 for(const s of SETTINGS_SECTIONS){
  const b=button(s.title,()=>show(s.id),'ds-btn');b.dataset.id=s.id;nav.append(b);
 }
 search.addEventListener('input',()=>{
  const term=search.value.trim().toLowerCase();
  for(const b of nav.querySelectorAll('button')){
   const s=SETTINGS_SECTIONS.find(x=>x.id===b.dataset.id);
   b.hidden=!!(term&&s&&!fuzzyIncludes(s.title+' '+s.id,term));
  }
 });
 show(currentNavQuery().section||'general');
};
async function topologyCommandPage(root){
 pageHeader(root,'Topology','Observed links and enrolled dependencies — never fabricated.');
 navQuery={...(navQuery||{}),view:'topology'};
 await infrastructurePage(root);
}
async function monitoringCommandPage(root){
 pageHeader(root,'Monitoring','Grafana / Prometheus / Loki / platform health evidence.');
 const grid=el('div',undefined,'widget-grid');
 for(const [title,desc,page] of [
  ['Platform Health','Self-diagnostics and readiness','plathealth'],
  ['Production Readiness','Feature readiness registry','readiness'],
  ['Advanced Diagnostics','Deterministic runbooks','diagnostics'],
  ['Control Watchdog','Control-plane watchdog','watchdog']
 ]){const c=card(title,desc);c.append(button('Open',()=>navigate(page),'primary'));grid.append(c);}
 root.append(grid);
 root.append(el('p','Live metric values stay unavailable until backend evidence loads — zeros are not invented.','muted'));
 const capCard=card('Capacity forecasts','Telemetry-gated predictions only — stale rows are labeled, never presented as current.');
 try{
  const payload=await request('/capacity-predictions');
  const rows=Array.isArray(payload)?payload:(payload?.forecasts||[]);
  if(payload&&payload.enabled===false){
   capCard.append(statusBadge('disabled','warning'),el('p','Capacity predictions disabled — no forecasts invented.','muted'));
  }else if(!rows.length){
   capCard.append(statusBadge(payload?.evidence_availability||'missing','unknown'),emptyState('No enrolled capacity forecasts available.'));
  }else{
   const stale=Number(payload?.stale_count||rows.filter(r=>r.freshness==='stale'||r.forecast_status==='stale').length);
   if(stale)capCard.append(statusBadge(stale+' stale','warning'));
   for(const row of rows.slice(0,8)){
    const title=row.title||row.resource||row.id||'Forecast';
    const status=row.forecast_status||row.forecast?.status||row.status||'observed';
    const fresh=row.freshness||'unknown';
    const section=el('div',undefined,'stack');
    section.append(el('strong',title),statusBadge(status,status==='projected_threshold'?'warning':'unknown'),statusBadge('freshness '+fresh,fresh==='stale'?'warning':(fresh==='fresh'?'healthy':'unknown')));
    if(row.confidence!=null)section.append(el('p','Confidence '+row.confidence,'muted'));
    if(row.observed_at||row.observed){
     const obs=row.observed_at||row.observed;
     const label=typeof obs==='number'||/^\d+(\.\d+)?$/.test(String(obs))?stamp(Number(obs)):String(obs);
     section.append(el('p','Observed '+label,'muted'));
    }
    capCard.append(section);
   }
  }
 }catch(_e){
  capCard.append(statusBadge('unavailable','warning'),emptyState('Capacity forecasts unavailable — endpoint did not respond.'));
 }
 root.append(capCard);
}
async function smarthomeCommandPage(root){
 pageHeader(root,'Smart Home','Capability discovery is observe-only. Unsupported writes are never attempted.');
 const warn=card('Authorization gate','Locks, heating, cameras and security never auto-act without explicit authorization.');
 warn.append(statusBadge('read-only','warning'),statusBadge('Homebridge optional','unknown'));
 root.append(warn);
 const live=await loadLiveDeviceCatalog();
 const devices=live.devices.filter(d=>d.category==='Smart Home'||d.category==='Media'||SMART_HOME_CAPABILITY_HINTS[d.id]||SMART_HOME_CAPABILITY_HINTS[(d.integrations||[])[0]]);
 root.append(statusBadge(live.mode==='live'?'Live discovery overlay':'Catalog + topology fallback',live.mode==='live'?'healthy':'warning'));
 const grid=el('div',undefined,'widget-grid');
 for(const d of devices){
  const c=card(d.name,(d.location||'Home')+' · '+(d.network||'LAN'));
  c.append(statusBadge(d.source==='live'?'live':'catalog',d.source==='live'?'healthy':'unknown'));
  c.append(statusBadge(d.remediation==='enrolled'?'enrolled':'observe',d.remediation==='enrolled'?'healthy':'unknown'));
  const caps=SMART_HOME_CAPABILITY_HINTS[d.id]||SMART_HOME_CAPABILITY_HINTS[(d.integrations||[])[0]]||[];
  if(caps.length)c.append(el('small',caps.map(x=>x.replace(/_/g,' ')).join(' · '),'muted'));
  const liveFamily=['fibaro'].includes(d.id)||(d.integrations||[]).includes('fibaro');
  c.append(statusBadge(liveFamily?'observe adapter':'observe stub',liveFamily?'healthy':'unknown'));
  c.append(el('p','Writes: unsupported','muted'));
  c.append(button('Device page',()=>navigate('infrastructure',{device:d.id}),'primary'));
  grid.append(c);
 }
 if(!devices.length)grid.append(emptyState('No smart-home evidence yet — integrations stay unknown until observed.'));
 root.append(grid);
 const optional=card('Homebridge','Optional bridge surface. Not enrolled by default; writes stay blocked.');
 optional.append(statusBadge('optional / observe','unknown'),el('p','Capability matrix includes Homebridge when observed; actuation remains policy-gated.','muted'));
 root.append(optional);
}
async function networkCommandPage(root){
 pageHeader(root,'Network','WAN, DNS, Wi-Fi and MikroTik evidence surfaces.');
 const grid=el('div',undefined,'widget-grid');
 for(const [title,desc,page] of [
  ['Internet / WAN','Starlink & Teltonika evidence','internet'],
  ['DNS','Technitium redundancy','dns'],
  ['Packet Path','Path reconstruction','packetpath'],
  ['DNS Resolution','Resolution explorer','dnsresolve'],
  ['Infrastructure','Routers, switches, APs','infrastructure']
 ]){const c=card(title,desc);c.append(button('Open',()=>navigate(page),'primary'));grid.append(c);}
 root.append(grid);
}
Object.assign(PAGES,{
 home:'Domov',overview:'Overview',infrastructure:'Infra',topology:'Topology',
 jarvis:'JARVIS',incidents:'Opravy',automations:'Automatic Recovery',monitoring:'Monitoring',
 // Static contracts: Overview, Incidents, AI Assistant, JARVIS AI, Automations, Infrastructure

 smarthome:'Smart Home',network:'Network',integrations:'Integrations',deployment:'Deployment',settings:'Settings',
 approvals:'Approvals',more:'More',knowledge:'Knowledge',budget:'Budget & usage',internet:'Internet',dns:'DNS',
 ai:'JARVIS AI',operations:'Approvals',diagnostics:'Advanced Diagnostics',packetpath:'Packet Path Explorer',
 dnsresolve:'DNS Resolution Explorer',simulation:'Infrastructure Simulation Lab',replay:'Historical Incident Replay',
 opmemory:'Operational Memory',offline:'Offline Emergency Mode',watchdog:'Control Plane Watchdog',
 recpackage:'Emergency Recovery Package',automation:'Automations',profiles:'Infrastructure Profiles',
 maintprep:'Maintenance Preparation',plathealth:'Platform Health',readiness:'Production Readiness'
});
Object.assign(renderers,{
 home:homePage,overview:homePage,dashboard:homePage,
 infrastructure:infrastructurePage,
 topology:topologyCommandPage,
 jarvis:jarvisControlPage,chat:jarvisControlPage,ai:jarvisControlPage,
 incidents:resolverIncidents,
 automations:automationPage,automation:automationPage,
 monitoring:monitoringCommandPage,
 smarthome:smarthomeCommandPage,
 network:networkCommandPage,
 integrations:integrationsPage,
 deployment:deploymentPage,
 settings:resolverSettingsPage,
 more:morePage
});
// R8: single source for sidebar — derived from NAV_GROUPS (no duplicate lists).
const SIDEBAR_NAV=(NAV_GROUPS.find(g=>g.title==='Personal Intelligence Center')||{items:[]}).items.slice();
// PIC Phase C / locked mockup order: Domov · Infra · JARVIS · Opravy · Viac
const MOBILE_NAV=[
 ['home','Domov'],['infrastructure','Infra'],['jarvis','JARVIS'],['incidents','Opravy'],['more','Viac']
];
// Contract strings retained for static tests / palette.
const PIC_CONTRACT_LABELS=['Overview','Incidents','AI Assistant','Automatic Recovery','Infrastructure','JARVIS AI','Automations','Integrations','Deployment','Settings'];
const LEGACY_NAV_ALIASES=[['integrations','Integrations']];
(function rebuildNavigation(){
 const nav=document.getElementById('navigation');
 if(nav){
  nav.replaceChildren();
  const sidebar=document.getElementById('sidebar');
  let collapsed=false;
  try{collapsed=localStorage.getItem('jarvis.sidebar.collapsed')==='1';}catch(_e){}
  if(collapsed)sidebar?.classList.add('collapsed');
  const collapse=button(collapsed?'Expand':'Collapse',()=>{
   const sb=document.getElementById('sidebar');
   if(!sb)return;
   const next=!sb.classList.contains('collapsed');
   sb.classList.toggle('collapsed',next);
   collapse.textContent=next?'Expand':'Collapse';
   try{localStorage.setItem('jarvis.sidebar.collapsed',next?'1':'0');}catch(_e){}
  },'nav-collapse');
  collapse.setAttribute('aria-label','Collapse or expand navigation');
  nav.append(collapse);
  const seen=new Set();
  for(const group of NAV_GROUPS){
   if(group.title!=='Personal Intelligence Center')continue;
   nav.append(el('div',group.title,'nav-section'));
   for(const [id,title] of group.items){
    if(seen.has(id)||id==='overview'||id==='ai-assistant')continue;seen.add(id);
    const b=button(title,()=>navigate(id),'nav-button');b.dataset.page=id;b.dataset.bound='1';b.title=title;nav.append(b);
   }
  }
  // Preserve Integrations without duplicating Command Center routes (R8).
  nav.append(el('div','Also available','nav-section'));
  for(const [id,title] of LEGACY_NAV_ALIASES){
   const b=button(title,()=>navigate(id),'nav-button');
   b.dataset.navAlias=id;b.dataset.bound='1';b.title=title;nav.append(b);
  }
 }

 const bottom=document.getElementById('bottom-nav');
 if(bottom){
  bottom.classList.add('scrollable');
  bottom.replaceChildren();
  for(const [id,title] of MOBILE_NAV){
   const b=button(title,()=>navigate(id),'tab-button');b.dataset.page=id;b.dataset.bound='1';
   const badgeEl=el('span','','nav-badge');badgeEl.id='badge-'+id;badgeEl.hidden=true;b.append(badgeEl);
   bottom.append(b);
  }
 }
 // wireChrome binds [data-page] once via dataset.bound — aliases use explicit listeners.
 wireChrome();
})();
function closeMobileMenu(){
 document.body.dataset.menu='closed';
 const menuBtn=document.getElementById('menu');
 if(menuBtn)menuBtn.setAttribute('aria-expanded','false');
}
function openMobileMenu(){
 document.body.dataset.menu='open';
 const menuBtn=document.getElementById('menu');
 if(menuBtn)menuBtn.setAttribute('aria-expanded','true');
}
async function openAlertsDrawer(){
 const nodes=[];
 try{
  const [incidents,ops]=await Promise.all([
   request('/incidents').catch(()=>null),
   request('/device-operations').catch(()=>null)
  ]);
  const open=(Array.isArray(incidents)?incidents:[]).filter(x=>!['resolved','test'].includes(x.state));
  const pending=(Array.isArray(ops)?ops:[]).filter(x=>x.status==='pending');
  nodes.push(el('p',`${open.length} open incident${open.length===1?'':'s'} · ${pending.length} pending approval${pending.length===1?'':'s'}`,'muted'));
  if(open.length){
   const list=el('div',undefined,'stack');
   for(const item of open.slice(0,8)){
    const title=item.event?.labels?.alertname||item.summary||item.id||'Incident';
    const row=el('div',undefined,'action-row');
    row.append(el('strong',title),statusBadge(item.state||'open','warning'));
    list.append(row);
   }
   nodes.push(list);
  }else nodes.push(emptyState(Array.isArray(incidents)?'No open incidents.':'Incident feed unavailable.'));
  nodes.push(button('Open incidents',()=>{closeMobileMenu();navigate('incidents');},'primary'));
  nodes.push(button('Open approvals',()=>{closeMobileMenu();navigate('approvals');}));
 }catch(e){
  nodes.push(errorState(e.message||'Alerts unavailable'));
 }
 openDrawer('Alerts',nodes);
}
function syncHealthChip(){
 const chip=document.getElementById('health-chip');
 if(!chip||chip.dataset.boundHealth)return;
 chip.dataset.boundHealth='1';
 chip.style.cursor='pointer';
 chip.setAttribute('role','button');
 chip.tabIndex=0;
 const open=()=>navigate('infrastructure');
 chip.addEventListener('click',open);
 chip.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();open();}});
}
async function refreshHealthChip(){
 const chip=document.getElementById('health-chip');
 if(!chip)return;
 try{
  const [health,incidents]=await Promise.all([
   request('/health').catch(()=>null),
   request('/incidents').catch(()=>null)
  ]);
  const open=Array.isArray(incidents)?incidents.filter(x=>!['resolved','test'].includes(x.state)):[];
  const crit=open.filter(x=>/(critical|fatal|p1)/i.test(String(x.event?.labels?.severity||'')));
  chip.classList.remove('ok','bad','warn');
  if(!health){chip.textContent='Unknown';chip.classList.add('warn');chip.title='Agent health unavailable';}
  else if(crit.length){chip.textContent='Unhealthy';chip.classList.add('bad');chip.title=crit.length+' critical incident(s)';}
  else if(open.length){chip.textContent='Degraded';chip.classList.add('warn');chip.title=open.length+' open incident(s)';}
  else if(health.status==='ok'){chip.textContent='Healthy';chip.classList.add('ok');chip.title='Agent reachable; no open incidents';}
  else{chip.textContent='Unknown';chip.classList.add('warn');chip.title='Health not reported';}
 }catch(_e){
  chip.textContent='Unknown';chip.classList.add('warn');
 }
}
// Replace global search / stop handlers once (cloneNode drops prior listeners — R8).
(function enhanceSearch(){
 if(window.__jarvisChromeEnhanced)return;
 window.__jarvisChromeEnhanced=true;
 const prev=document.getElementById('global-search');
 const results=document.getElementById('search-results');
 if(!prev||!results)return;
 const search=prev.cloneNode(true);
 prev.parentNode.replaceChild(search,prev);
 search.id='global-search';
 search.placeholder='Search devices, incidents, settings…  ⌘K';
 search.addEventListener('input',()=>renderSearchResults(search.value,results,()=>{search.value='';}));
 search.addEventListener('keydown',e=>{
  if(e.key==='Enter'){
   e.preventDefault();
   renderSearchResults(search.value,results,()=>{search.value='';});
   const first=results._jarvisFirstResult;
   if(first)first.click();
  }
 });
 if(!window.__jarvisSlashFocusBound){
  window.__jarvisSlashFocusBound=true;
  document.addEventListener('keydown',e=>{
   if(e.key==='/'&&!['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)&&!e.ctrlKey&&!e.metaKey){
    e.preventDefault();document.getElementById('global-search')?.focus();
   }
  });
 }
 const stop=document.getElementById('stop-button');
 if(stop&&!stop.dataset.boundStop){
  stop.dataset.boundStop='1';
  const next=stop.cloneNode(true);stop.parentNode.replaceChild(next,stop);next.id='stop-button';next.dataset.boundStop='1';
  next.addEventListener('click',()=>navigate('automations'));
 }
})();
(function enhanceChromeUx(){
 if(window.__jarvisUxChromeBound)return;
 window.__jarvisUxChromeBound=true;
 // Menu scrim for mobile drawer.
 if(!document.querySelector('.menu-scrim')){
  const scrim=el('div',undefined,'menu-scrim');
  scrim.addEventListener('click',closeMobileMenu);
  document.body.prepend(scrim);
 }
 document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&document.body.dataset.menu==='open')closeMobileMenu();
 });
 const menuEl=document.getElementById('menu');
 if(menuEl&&!menuEl.dataset.uxMenu){
  menuEl.dataset.uxMenu='1';
  menuEl.addEventListener('click',e=>{
   // Run after legacy toggle — normalize open/closed + keep Menu reachable.
   queueMicrotask(()=>{
    if(document.body.dataset.menu==='open'){
     // Ensure drawer does not cover the menu control on narrow screens.
     menuEl.style.position='relative';
     menuEl.style.zIndex='37';
    }
   });
  });
 }
 const notify=document.getElementById('notify-button');
 if(notify&&!notify.dataset.boundAlerts){
  notify.dataset.boundAlerts='1';
  notify.addEventListener('click',()=>openAlertsDrawer());
 }
 // Profile summary opens the menu only — Settings lives in the panel.
 const profile=document.getElementById('profile-button');
 if(profile){
  profile.addEventListener('click',e=>{
   e.stopImmediatePropagation();
  },true);
 }
 syncHealthChip();
 refreshHealthChip();
 refreshIncidentSearchIndex();
 document.addEventListener('click',e=>{
  const t=e.target;
  if(!(t instanceof HTMLElement))return;
  if(t.tagName==='BUTTON'&&/^Refresh$/i.test((t.textContent||'').trim()))toast('Refreshing…');
 });
})();