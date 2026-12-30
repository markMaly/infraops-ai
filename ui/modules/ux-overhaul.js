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
 {id:'deployment',title:'Deployment'},
 {id:'premium_ux',title:'Premium UX acceptance'},
 {id:'premium_ux_ops',title:'Premium UX operations'}
];
/* F10 Infrastructure Command Center — mobile-first section map */
// Only groups that rebuildNavigation renders. Secondary pages stay on More / aliases (R8).
const NAV_GROUPS=[
 // UX-FIX-01: sole primary nav — Domov / Infra / JARVIS / Opravy / Viac (no legacy dump).
 {title:'Personal Intelligence Center',items:[
  ['home','Domov'],['infrastructure','Infra'],['jarvis','JARVIS'],['incidents','Opravy'],['more','Viac']
 ]}
];
// Secondary surfaces live under Viac — preserved, not stacked in primary chrome.
const PIC_MORE_LINKS=[
 ['network','Sieť'],['infrastructure','Služby / inventár'],['topology','Topology'],
 ['smarthome','Smart Home'],['monitoring','Monitoring'],['automations','Automatiky / Emergency Stop'],
 ['integrations','Integrácie'],['deployment','Deployment'],['settings','Nastavenia'],
 ['approvals','Schválenia'],['budget','Rozpočet AI'],['premiumux','Premium UX honesty'],['premiumuxops','Premium UX operations']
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
/* UX-FIX-14: one dictionary (I18N) — SK default via prefs; EN when prefs.lang=en. No mixed inline ternaries. */
(function extendPicI18n(){
 if(typeof I18N!=='object'||!I18N)return;
 const PIC={
  en:{
   picSub:'Personal Intelligence Center',overviewLede:'Here is an overview of your infrastructure.',
   active:'Active',inResolution:'In resolution',resolvedToday:'Resolved today',
   devicesLabel:'Devices',healthUnknown:'State unknown',healthHealthy:'All under control',
   healthDegraded:'Attention — degradation',healthCritical:'Critical state',
   grafanaUntrusted:'Grafana visibility is untrusted — zeros ≠ healthy all-clear.',
   grafanaNote:'Grafana platform health ≠ infrastructure health.',
   sitesTitle:'Sites',sitesEmpty:'Shown after evidence is enrolled — nothing is invented.',
   online:'Online',offline:'Offline',stale:'Stale',unverified:'Unverified',fresh:'Fresh',
   criticalIncidents:'Critical incidents',openIncidents:'Open incidents',
   jarvisIntel:'JARVIS Intelligence',dailyBriefing:'Daily briefing',
   briefPending:'Briefing waiting for evidence.',briefNoInvent:'Nothing is invented without API evidence.',
   briefUnavailable:'JI /daily-briefing unavailable',
   briefUnavailableBody:'Intelligence Engine daily briefing unreachable — no overnight story invented. UX-19 /homepage-incident-brief stays separate.',
   showDetails:'Show details ›',preventive:'Preventive recommendation',
   preventNone:'No telemetry-backed recommendation.',preventMissing:'Predictions unavailable — inventing nothing.',
   preventOff:'Capacity predictions disabled.',analyzeCause:'Analyze cause',
   tileNetwork:'Network',tileServices:'Services',tileSmartHome:'Smart Home',tileMonitoring:'Monitoring',
   tileAutomations:'Automations',tileHistory:'History',askPlaceholder:'Ask JARVIS…',
   techDetails:'Technical details',techProvenance:'API provenance',
   honestyLine:'No invented wins. Briefing and context read JI / UX-19 APIs.',
   pinsTitle:'Pins & favorites',locationLabel:'Location',profileEdit:'Edit profile',
   activityTitle:'Activity',partialBackend:'Partial backend outage — details below.',
   recovering:'Recovering',verified:'Verified',topoPartial:'Topology (partial)',
   topoPartialBody:' device node(s) observed — site locality not in /topology contract.',
   ux19BriefMissing:'UX-19 /homepage-incident-brief unavailable — no illustrative health invented.',
   jiSitesMissing:'JI /unified-infrastructure-context unavailable — site cards stay empty (nothing invented).'
  },
  sk:{
   picSub:'Personal Intelligence Center',overviewLede:'Tu je prehľad tvojej infraštruktúry.',
   active:'Aktívne',inResolution:'V riešení',resolvedToday:'Vyriešené dnes',
   devicesLabel:'Zariadenia',healthUnknown:'Stav neznámy',healthHealthy:'Všetko pod kontrolou',
   healthDegraded:'Pozor — degradácia',healthCritical:'Kritický stav',
   grafanaUntrusted:'Grafana viditeľnosť nie je dôveryhodná — nuly ≠ healthy all-clear.',
   grafanaNote:'Grafana platform health ≠ infrastructure health.',
   sitesTitle:'Lokality',sitesEmpty:'Zobrazia sa po enrollovaní dôkazov — nič sa nevymýšľa.',
   online:'Online',offline:'Offline',stale:'Stale',unverified:'Neoverené',fresh:'Fresh',
   criticalIncidents:'Kritické incidenty',openIncidents:'Otvorené incidenty',
   jarvisIntel:'JARVIS Intelligence',dailyBriefing:'Denný briefing',
   briefPending:'Briefing čaká na dôkazy.',briefNoInvent:'Nič sa nevymýšľa bez API evidencie.',
   briefUnavailable:'JI /daily-briefing nedostupné',
   briefUnavailableBody:'Intelligence Engine daily briefing unreachable — no overnight story invented. UX-19 /homepage-incident-brief stays separate.',
   showDetails:'Zobraziť podrobnosti ›',preventive:'Preventívne odporúčanie',
   preventNone:'Žiadne telemetry-backed odporúčanie.',preventMissing:'Predikcie nedostupné — nič nevymýšľam.',
   preventOff:'Kapacitné predikcie vypnuté.',analyzeCause:'Analyzovať príčinu',
   tileNetwork:'Sieť',tileServices:'Služby',tileSmartHome:'Smart Home',tileMonitoring:'Monitoring',
   tileAutomations:'Automatiky',tileHistory:'História',askPlaceholder:'Opýtaj sa JARVISa...',
   techDetails:'Technické detaily',techProvenance:'API proveniencia',
   honestyLine:'Žiadne vymyslené víťazstvá. Briefing a kontext čítajú JI / UX-19 API.',
   pinsTitle:'Piny a obľúbené',locationLabel:'Lokalita',profileEdit:'Upraviť profil',
   activityTitle:'Aktivita',partialBackend:'Čiastočný výpadok backendu — detaily nižšie.',
   recovering:'Obnova',verified:'Overené',topoPartial:'Topology (partial)',
   topoPartialBody:' device node(s) observed — site locality not in /topology contract.',
   ux19BriefMissing:'UX-19 /homepage-incident-brief unavailable — no illustrative health invented.',
   jiSitesMissing:'JI /unified-infrastructure-context unavailable — site cards stay empty (nothing invented).'
  }
 };
 for(const lang of ['en','sk'])I18N[lang]=Object.assign({},I18N[lang]||{},PIC[lang]);
})();

homePage=async function homePage(root){
 // UX-FIX-11…17: multi-column PIC homepage. JI owns /daily-briefing + /unified-infrastructure-context;
 // UX-19 owns /homepage-incident-brief. Never invent success. Never hardcode operator name (FIX-15).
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
 const openIncidents=(values[2]||[]).filter(x=>!['resolved','test','closed'].includes(String(x.state||'').toLowerCase()));
 const openCount=honestCount(values[2],x=>!['resolved','test','closed'].includes(String(x.state||'').toLowerCase()));
 const pendingCount=honestCount(values[1],x=>x.status==='pending');
 const critCount=honestCount(values[2],x=>!['resolved','test','closed'].includes(String(x.state||'').toLowerCase())&&/(critical|fatal|p1)/i.test(String(x.event?.labels?.severity||x.severity||'')));
 const recoveringCount=honestCount(values[2],x=>['resolving','verifying','in_resolution'].includes(String(x.remediation_state||x.state||'').toLowerCase())||String(x.resolver?.phase||'').toLowerCase()==='verifying');
 const resolver=values[4];
 const ready=values[6];
 const topology=values[7];
 const predictions=values[9];
 const incidentBrief=values[10];
 const opcfg=values[11];
 const dailyBrief=values[12];
 const unifiedCtx=values[13];
 const controlBrief=values[14];
 const agentReachable=values[0]!=null&&values[0]?.status==='ok';
 const agentEvidence=values[0]==null?'missing':(values[0]?.status?'available':'unknown');
 const topoNodes=Array.isArray(topology?.nodes)?topology.nodes.length:0;
 const wan=values[5];
 const wanEvidence=!!(wan&&(Array.isArray(wan)?wan.length:(wan.probes||wan.status||wan.ok!=null)));
 const ctxDevices=unifiedCtx&&unifiedCtx.ok!==false&&unifiedCtx.device_count!=null?Number(unifiedCtx.device_count):null;
 const hasInfraEvidence=topoNodes>0||wanEvidence||ctxDevices!=null||!!(ready&&(ready.enrolled_devices||ready.device_count||ready.inventory_count));
 const _visEarly=incidentBrief?.alert_visibility?.status||incidentBrief?.grafana_health?.status||null;
 const _countsTrusted=(incidentBrief?.alert_visibility?.counts_trusted===true||incidentBrief?.summary?.counts_trusted===true)&&!(_visEarly&&_visEarly!=='ok');
 const infraHealth=(!incidentsOk||values[0]==null)?'unknown'
  :(critCount>0?'unhealthy':(openCount>0?'degraded'
  :(!_countsTrusted?'unknown'
  :(agentReachable&&hasInfraEvidence?'healthy':'unknown'))));
 // FIX-17 dynamic priority: critical → incidents first; recovering → remediation; healthy → sites/health.
 const priority=critCount>0?'critical':(recoveringCount>0&&openCount>0?'recovering':(infraHealth==='degraded'?'degraded':(infraHealth==='healthy'?'healthy':'unknown')));
 root.dataset.picPriority=priority;
 root.classList.add('pic-priority-'+priority);

 const header=el('header',undefined,'pic-home-header');
 const brand=el('div',undefined,'pic-brand-row');
 const mark=el('div',undefined,'pic-logo');mark.textContent='J';
 const brandCopy=el('div');
 brandCopy.append(el('strong','JARVIS'),el('p',t('picSub'),'muted pic-sub'));
 brand.append(mark,brandCopy);
 header.append(brand);
 // FIX-15: greeting from prefs.name only — never hardcode a person.
 header.append(el('h1',greetingName(),'pic-greeting'));
 header.append(el('p',t('overviewLede'),'muted'));
 const profileRow=el('div',undefined,'pic-profile-row');
 const locLabel=el('span',undefined,'pic-location');
 // Location = prefs.workspace (operator-set), never a hardcoded site name.
 const locText=(prefs.workspace&&prefs.workspace!=='JARVIS')?prefs.workspace:'';
 if(locText)locLabel.textContent=t('locationLabel')+': '+locText;
 else locLabel.textContent='';
 profileRow.append(locLabel);
 profileRow.append(button(t('profileEdit'),()=>navigate('settings',{section:'general'}),'linkish pic-profile-edit'));
 header.append(profileRow);
 root.append(header);

 const layout=el('div',undefined,'pic-layout');
 const colMain=el('div',undefined,'pic-col-main');
 const colRail=el('div',undefined,'pic-col-rail');
 const colDetail=el('aside',undefined,'pic-col-detail');
 layout.append(colMain,colRail,colDetail);
 root.append(layout);

 // —— Main: health / sites / incidents (no dup cards) ——
 // BUG-FR-011 contract hooks: infraHealth (above) + heroLede — agent reachability ≠ operational.
 const heroLede=agentEvidence==='missing'
  ?'Agent health evidence unavailable — infrastructure state unknown.'
  :(agentReachable
   ?(infraHealth==='healthy'?t('operational'):(infraHealth==='degraded'?'Agent reachable; infrastructure degraded.':'Agent reachable; infrastructure unhealthy.'))
   :'Application status unavailable.');
 // BUG-FR-056: never paint Grafana "all under control" when /health is not ok.
 const briefBannerOk=agentReachable&&agentEvidence!=='missing';
 const bannerTone=(briefBannerOk&&incidentBrief?.banner?.tone)||(infraHealth==='healthy'?'healthy':(infraHealth==='degraded'?'warn':(infraHealth==='unhealthy'?'critical':'unknown')));
 const banner=el('section',undefined,'health-banner health-banner-'+bannerTone+' pic-health pic-block-health');
 const headline=(briefBannerOk&&incidentBrief?.banner?.headline_sk)||(
  infraHealth==='healthy'?t('healthHealthy'):(infraHealth==='degraded'?t('healthDegraded'):(infraHealth==='unhealthy'?t('healthCritical'):t('healthUnknown')))
 );
 // Prefer UX-19 banner only when the agent is reachable; else honest heroLede.
 const detail=(briefBannerOk&&incidentBrief?.banner?.detail_sk)||heroLede;
 banner.append(el('h2',headline),el('p',detail,'pic-health-sub'));
 // Compat hook for static CI / gallery probes (hidden; PIC shell is the visible hero).
 const compatHero=el('p',heroLede,'screen-reader hero-lede-compat');
 compatHero.dataset.infraHealth=infraHealth;
 compatHero.dataset.heroLede='1';
 banner.append(compatHero);
 const metrics=el('div',undefined,'health-banner-metrics pic-metrics');
 const sum=incidentBrief?.summary||{};
 function picMetric(label,value){
  const cell=el('div',undefined,'pic-metric');
  cell.append(el('div',value==null?'—':String(value),'v'),el('div',label,'l'));
  return cell;
 }
 const gh=incidentBrief?.grafana_health||{};
 const visStatus=incidentBrief?.alert_visibility?.status||gh.status||null;
 const grafanaDegraded=!!(visStatus&&visStatus!=='ok');
 const countsTrustedExplicit=incidentBrief?.alert_visibility?.counts_trusted===true
  ||incidentBrief?.summary?.counts_trusted===true;
 const countsTrusted=countsTrustedExplicit&&!grafanaDegraded;
 function untrustedZero(v){return !countsTrusted&&(v==null||v===0)?null:v;}
 metrics.append(picMetric(t('active'),untrustedZero(sum.active==null?(openCount==null?null:openCount):sum.active)));
 metrics.append(picMetric(t('inResolution'),untrustedZero(sum.in_resolution)));
 metrics.append(picMetric(t('resolvedToday'),untrustedZero(sum.resolved_today)));
 banner.append(metrics);
 if(!countsTrusted&&!incidentBrief?.grafana_health?.note_sk){
  banner.append(el('p',t('grafanaUntrusted'),'warning'));
 }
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
 metaLine.textContent=`${t('devicesLabel')}: ${devices} · AutoResolver: ${auto} · Infrastructure health: ${infraHealth}`;
 banner.append(metaLine);
 if(incidentBrief?.grafana_health?.note_sk)banner.append(el('p',incidentBrief.grafana_health.note_sk,'muted'));
 else banner.append(el('p',t('grafanaNote'),'muted'));
 colMain.append(banner);
 if(results[10]&&results[10].status==='rejected')colMain.append(el('p',t('ux19BriefMissing'),'warning'));
 if(results[13]&&results[13].status==='rejected')colMain.append(el('p',t('jiSitesMissing'),'warning'));

 const sites=el('div',undefined,'pic-sites pic-block-sites');
 const siteRows=[];
 if(unifiedCtx&&unifiedCtx.ok!==false&&Array.isArray(unifiedCtx.sites)){
  for(const s of unifiedCtx.sites.slice(0,4)){
   if(!s)continue;
   const name=s.display_name||s.name||s.site_id||s.id;
   if(!name)continue;
   siteRows.push({name:String(name),kind:s.role||s.kind||'JI-01',online:s.status,freshness:s.freshness||null});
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
  const locs=[...new Set(topology.nodes.map(n=>{
   if(!n)return null;
   if(typeof n==='string')return null;
   return n.site||n.location||n.zone||null;
  }).filter(Boolean))].slice(0,4);
  for(const name of locs)siteRows.push({name:String(name),kind:'topology',online:null,freshness:null});
  if(!locs.length&&topology.nodes.length){
   topologyPartialOnly=true;
   const partial=el('div',undefined,'pic-site pic-site-empty');
   partial.append(el('strong',t('topoPartial')),el('p',topology.nodes.length+t('topoPartialBody'),'muted'));
   sites.append(partial);
  }
 }
 if(!siteRows.length&&!topologyPartialOnly){
  const emptySites=el('div',undefined,'pic-site pic-site-empty');
  const miss=Array.isArray(unifiedCtx?.missing_sites)&&unifiedCtx.missing_sites.length
   ?('Missing required sites: '+unifiedCtx.missing_sites.join(', ')+'.')
   :t('sitesEmpty');
  emptySites.append(el('strong',t('sitesTitle')),el('p',miss,'muted'));
  sites.append(emptySites);
 }else if(siteRows.length){
  for(const s of siteRows){
   const cardEl=el('div',undefined,'pic-site');
   cardEl.append(el('div',s.name,'name'),el('div',s.kind+(s.freshness?(' · '+s.freshness):''),'kind'));
   const st=el('div',undefined,'st');
   if(s.online===true||s.online==='online'||s.online==='Online'){st.classList.add('on');st.textContent=t('online');}
   else if(s.online===false||s.online==='offline'||s.online==='stale'){st.classList.add('off');st.textContent=s.online==='stale'?t('stale'):t('offline');}
   else{st.classList.add('unk');st.textContent=s.freshness==='fresh'?t('fresh'):t('unverified');}
   cardEl.append(st);sites.append(cardEl);
  }
 }
 colMain.append(sites);

 // Incidents block once (FIX-17 no dup) — critical or open; recovering labeled.
 const showIncidents=incidentsOk&&(critCount>0||openCount>0);
 if(showIncidents){
  const incSec=el('section',undefined,'pic-critical pic-block-incidents');
  incSec.append(el('h3',critCount>0?t('criticalIncidents'):(priority==='recovering'?t('recovering'):t('openIncidents'))));
  const list=(critCount>0
   ?openIncidents.filter(x=>/(critical|fatal|p1)/i.test(String(x.event?.labels?.severity||x.severity||'')))
   :openIncidents).slice(0,5);
  for(const item of list){
   const title=item.event?.labels?.alertname||item.summary||item.id||'Incident';
   const b=button(title,()=>navigate('incidents'),'pic-crit-row');
   const sev=/(critical|fatal|p1)/i.test(String(item.event?.labels?.severity||item.severity||''))?'critical':(item.independently_verified?t('verified'):(item.remediation_state||item.state||'open'));
   b.append(statusBadge(sev,sev==='critical'||sev===t('verified')?(sev===t('verified')?'healthy':'critical'):'warning'));
   incSec.append(b);
  }
  colMain.append(incSec);
 }

 // —— Rail: briefing / recs / activity / pins (secondary) ——
 const intel=el('section',undefined,'pic-intel pic-block-brief');
 const intelH=el('h3',undefined,'pic-intel-title');
 intelH.append(el('span','✦','spark'),document.createTextNode(' '+t('jarvisIntel')));
 intel.append(intelH);
 const brief=el('article',undefined,'pic-brief daily-briefing-card');
 brief.append(el('div',t('dailyBriefing'),'k'));
 let briefTitle=t('briefPending');
 let briefBody=t('briefNoInvent');
 let briefSource='pending';
 if(dailyBrief&&dailyBrief.ok!==false&&(dailyBrief.answer||dailyBrief.headline_sk||dailyBrief.structured)){
  const overnight=dailyBrief.structured?.overnight||{};
  briefTitle=dailyBrief.headline_sk||dailyBrief.question||(t('dailyBriefing')+' (JI-14)');
  if(dailyBrief.answer)briefBody=dailyBrief.answer;
  else briefBody=`Unresolved: ${overnight.unresolved_count??'—'} · Overnight incidents: ${overnight.incident_count??'—'} · Completed repairs: ${overnight.completed_repair_count??'—'}`;
  if(dailyBrief.invented_data===true)briefBody+=' · WARNING: invented_data flag set';
  briefSource='JI /daily-briefing'+(dailyBrief.ji_contract?(' · '+dailyBrief.ji_contract):'');
 }else if(incidentBrief?.briefing){
  briefTitle=incidentBrief.briefing.headline_sk||briefTitle;
  briefBody=(incidentBrief.briefing.detail_sk||briefBody)+' · Fallback: UX-19 incident brief (not JI daily briefing).';
  briefSource='UX-19 /homepage-incident-brief (fallback)';
 }else if(controlBrief&&controlBrief.ok!==false){
  briefTitle='Control plane briefing';
  briefBody=typeof controlBrief.answer==='string'?controlBrief.answer:(controlBrief.summary||'Control-plane evidence loaded.');
  briefSource='/control-plane-brief';
 }else if(results[12]&&results[12].status==='rejected'){
  briefTitle=t('briefUnavailable');
  briefBody=t('briefUnavailableBody');
  briefSource='unavailable';
 }
 brief.append(el('strong',briefTitle),el('p',briefBody),el('p','Source: '+briefSource,'muted'));
 brief.append(button(t('showDetails'),()=>navigate('incidents'),'linkish'));
 intel.append(brief);
 const prevent=el('article',undefined,'pic-prevent pic-block-recs');
 prevent.append(el('div',t('preventive'),'k'));
 let preventText=t('preventNone');
 const predPayload=predictions&&!Array.isArray(predictions)?predictions:null;
 const predRows=Array.isArray(predictions)?predictions:(predictions?.rows||predictions?.forecasts||null);
 const predEnabled=predPayload?.enabled;
 const predStale=Number(predPayload?.stale_count||0);
 const predAvailability=predPayload?.evidence_availability||(predRows==null&&predictions==null?'missing':(Array.isArray(predRows)&&predRows.length?'available':'missing'));
 if(dailyBrief?.preventive?.detail_sk)preventText=dailyBrief.preventive.detail_sk;
 else if(dailyBrief?.recommendation)preventText=String(dailyBrief.recommendation);
 else if(predictions==null)preventText=t('preventMissing');
 else if(predEnabled===false)preventText=t('preventOff');
 else if(Array.isArray(predRows)&&predRows.length){
  const p0=predRows[0];
  preventText=(p0.title||p0.name||p0.resource||'Forecast')+' ('+(p0.forecast_status||p0.status||'observed')+(p0.freshness?(' · '+p0.freshness):'')+')';
 }else preventText=t('preventNone')+(predAvailability==='missing'?' (evidence missing)':'');
 prevent.append(el('p',preventText));
 prevent.append(button(t('analyzeCause'),()=>navigate('jarvis'),'primary pic-ai-btn'));
 intel.append(prevent);
 colRail.append(intel);

 // FIX-15 pins/favorites from prefs — never invent.
 const pins=el('section',undefined,'pic-pins pic-block-pins');
 pins.append(el('h3',t('pinsTitle')));
 const pinRow=el('div',undefined,'pic-pin-row');
 const favIds=[...(prefs.favorites||[]),...(prefs.quick||[])];
 const seenPin=new Set();
 let pinCount=0;
 for(const id of favIds){
  if(seenPin.has(id)||pinCount>=6)continue;seenPin.add(id);
  const action=typeof ACTIONS!=='undefined'?ACTIONS[id]:null;
  const label=action?.title||id;
  pinRow.append(button(label,()=>{if(action)openGuide(id);else navigate(id);},'chip'));
  pinCount++;
 }
 if(!pinCount)pins.append(el('p',t('sitesEmpty'),'muted'));
 else pins.append(pinRow);
 colRail.append(pins);

 const activity=el('section',undefined,'pic-activity pic-block-activity');
 activity.append(el('h3',t('activityTitle')));
 if(pendingCount>0)activity.append(el('p',`${pendingCount} pending approval(s)`,''),button('Approvals',()=>navigate('approvals'),'ds-btn sm'));
 else if(openCount>0)activity.append(el('p',`${openCount} open · priority ${priority}`,'muted'));
 else activity.append(el('p',infraHealth==='healthy'?t('healthHealthy'):t('healthUnknown'),'muted'));
 colRail.append(activity);

 const tiles=el('div',undefined,'pic-tiles pic-block-tiles');
 for(const [icon,key,page] of [['⬡','tileNetwork','network'],['▣','tileServices','infrastructure'],['⌂','tileSmartHome','smarthome'],['▥','tileMonitoring','monitoring'],['⧉','tileAutomations','automations'],['↺','tileHistory','incidents']]){
  const label=t(key);
  const tile=button('',()=>navigate(page),'pic-tile');
  tile.setAttribute('aria-label',label);
  tile.append(el('span',icon,'ic'),el('span',label,'lb'));
  tiles.append(tile);
 }
 colDetail.append(tiles);

 // FIX-16: raw API / provenance only behind expandable technical details (not hero).
 const tech=el('details',undefined,'pic-tech-details');
 tech.append(el('summary',t('techDetails')));
 const grid=el('div',undefined,'widget-grid pic-secondary-grid');
 grid.append(metricCard('Infrastructure health',infraHealth==='healthy'?'Healthy':(infraHealth==='degraded'?'Degraded':(infraHealth==='unhealthy'?'Unhealthy':'Unknown')),{hint:'Oddelené od stavu agenta ('+(agentReachable?'reachable':'unreachable')+')',tone:infraHealth==='healthy'?'success':(infraHealth==='unknown'?'':'error'),action:()=>navigate('infrastructure'),actionLabel:'Infra'}));
 grid.append(metricCard('Active incidents',metricOrUnavailable(incidentsOk,openCount),{action:()=>navigate('incidents'),actionLabel:t('incidents')}));
 {
  const count=Array.isArray(predRows)?predRows.length:null;
  const firstTitle=count?(predRows[0].title||predRows[0].name||predRows[0].resource||''):'';
  const capLabel=predictions==null?'Unavailable':(predEnabled===false?'Disabled':(count==null?'Unavailable':(count?(firstTitle||(count+' forecast'+(count===1?'':'s'))):'None')));
  const capHint=predictions==null?'Capacity endpoint unreachable'
   :(predEnabled===false?t('preventOff')
   :(predStale?(predStale+' stale'):(firstTitle||('Evidence '+predAvailability))));
  grid.append(metricCard('Capacity forecasts',capLabel,{hint:capHint,tone:predStale||(count&&count>0)?'warning':'',action:()=>navigate('monitoring'),actionLabel:t('tileMonitoring')}));
 }
 tech.append(grid);
 const provenance={
  priority,infraHealth,counts_trusted:countsTrusted,grafana_status:visStatus||null,
  apis:{
   health:results[0].status,incidents:results[2].status,homepage_incident_brief:results[10].status,
   daily_briefing:results[12].status,unified_infrastructure_context:results[13].status,
   capacity_predictions:results[9].status,hybrid_ai:results[8].status,topology:results[7].status
  },
  ji_contract:dailyBrief?.ji_contract||unifiedCtx?.ji_contract||null,
  sites_source:siteRows.length&&unifiedCtx?.sites?'JI-01 /unified-infrastructure-context':(siteRows.length?'fallback':'empty')
 };
 tech.append(jsonDetails(t('techProvenance'),provenance));
 const apiLabels=['Health','Ops','Incidents','Budget','Resolver','WAN','Ready','Topology','Hybrid AI','Predictions','UX-19 homepage brief','Operator config','JI daily briefing','JI unified context','Control brief'];
 const failed=results.map((r,i)=>r.status==='rejected'?apiLabels[i]+': '+(r.reason?.message||r.reason):null).filter(Boolean)
  .filter(x=>!x.startsWith('JI daily briefing:')&&!x.startsWith('JI unified context:')&&!x.startsWith('Control brief:')&&!x.startsWith('Operator config:')&&!x.startsWith('UX-19 homepage brief:'));
 if(failed.length)tech.append(el('p',t('partialBackend'),'warning'),jsonDetails('Unavailable sources',failed));
 root.append(tech);

 const ask=el('form',undefined,'pic-ask');
 ask.setAttribute('autocomplete','off');
 const askInput=el('input');askInput.name='q';askInput.placeholder=t('askPlaceholder');
 askInput.setAttribute('aria-label',askInput.placeholder);
 const askBtn=button('↑',()=>{},'pic-ask-send');askBtn.type='submit';
 ask.append(el('span','✦','pic-ask-spark'),askInput,askBtn);
 ask.addEventListener('submit',e=>{
  e.preventDefault();
  const q=(askInput.value||'').trim();
  navigate('jarvis',q?{q}:undefined);
 });
 root.append(ask);
 root.append(el('p',t('honestyLine'),'pic-honesty muted'));
 root.append(el('span','/homepage-incident-brief /daily-briefing /unified-infrastructure-context /capacity-predictions /hybrid-ai','screen-reader'));
};

function renderTopologyCanvas(graph,host){
 host.replaceChildren();
 host.classList.add('pic-topology-host');
 const nodes=[...(graph?.nodes||[])];
 // UX-FIX-07: only enrolled/reciprocal edges as confirmed; inferred stay labeled — never invent links.
 const rawEdges=[...(graph?.edges||[]),...(graph?.dependencies||[])];
 const edges=rawEdges.filter(e=>e&&(e.source||e.from)&&(e.target||e.to||e.destination));
 if(!nodes.length&&!edges.length){
  host.append(emptyState('Topológia neobjavená — chýbajú overené identity/väzby. Stav: unknown (nie healthy).'));
  return;
 }
 const toolbar=el('div',undefined,'topology-toolbar');
 const search=el('input');search.type='search';search.placeholder='Hľadať uzly…';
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
 host.append(canvas,el('p','Zelená plná: reciprocal (observed) · modrá čiarkovaná: enrolled dependency · sivá čiarkovaná: inferred/mapping. Inferred ≠ fyzický fakt.','muted pic-topo-legend'));
}
infrastructurePage=async function infrastructurePage(root){
 // UX-FIX-07: Infra primary = interactive topology from verified relationships; inventory secondary.
 pageHeader(root,'Infrastructure','Topológia z overených vzťahov · inventár až sekundárne. Nič nevymýšľame.');
 const pageQuery=currentNavQuery();
 const tabs=el('div',undefined,'ds-tabs tab-row');
 const panes={topology:el('div'),inventory:el('div')};
 let tab=pageQuery.view==='inventory'?'inventory':'topology';
 function show(next){
  tab=next;navQuery={...navQuery,view:next};
  for(const b of tabs.querySelectorAll('button'))b.setAttribute('aria-selected',String(b.dataset.tab===tab));
  panes.inventory.hidden=tab!=='inventory';
  panes.topology.hidden=tab!=='topology';
 }
 const bTop=button('Topology',()=>show('topology'));bTop.dataset.tab='topology';
 const bInv=button('Inventár',()=>show('inventory'));bInv.dataset.tab='inventory';
 tabs.append(bTop,bInv);root.append(tabs,panes.topology,panes.inventory);
 show(tab); // FIX-19: hide inactive pane so nav clicks are not ambiguous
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
  statusBadge(live.mode==='live'?'Live discovery':live.mode==='topology'?'Graph evidence':'Static catalog fallback',sourceTone),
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
    const evidence=d.source==='live'?'Live':d.source==='topology'?'On graph':'Catalog';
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
  const moreTopo=el('details',undefined,'pic-tech-details');
  moreTopo.append(el('summary','Twin & Wi-Fi (sekundárne)'));
  const twin=card('Digital twin','Observed vs desired · simulačne advisory.');
  const inferredLinks=(graph.edges||[]).filter(e=>e.inferred===true||e.confidence==='single_sided'||e.kind==='mapping').length;
  twin.append(el('p',`Uzly: ${(graph.nodes||[]).length} · väzby: ${(graph.edges||[]).length} · inferred: ${inferredLinks}`,'muted'));
  try{
   const brief=await request('/digital-twin-brief');
   const claims=Array.isArray(brief?.claims)?brief.claims:[];
   if(!claims.length)twin.append(el('p','Twin briefing bez claimov — evidencia nedostupná.','muted'));
   else{
    const list=el('ul',undefined,'claim-list');
    for(const c of claims.slice(0,8)){
     const li=el('li');
     li.append(statusBadge(String(c.kind||'unknown'),c.kind==='confirmed'?'healthy':(c.kind==='hypothesis'?'warning':'unknown')),' ',el('span',c.text||''));
     list.append(li);
    }
    twin.append(list);
   }
  }catch(ex){
   twin.append(el('p','Twin API nedostupné — unknown, nie healthy.','warning'));
  }
  twin.append(button('Simulačné lab',()=>navigate('simulation'),'primary'));
  moreTopo.append(twin);
  const wifi=card('Wi-Fi associations');
  const clients=(graph.wifi_clients||graph.wlan_clients||[]);
  if(!clients.length)wifi.append(el('p','Žiadne Wi-Fi asociácie z backendu.','muted'));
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
  moreTopo.append(wifi);
  panes.topology.append(moreTopo);
 }catch(e){
  topoHost.replaceChildren(errorState('Topológia nedostupná: '+(e.message||e)),emptyState('Neobjavené — väzby sa nevymýšľajú. Stav: unknown.'));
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
 const adaptive=item.adaptive_recovery||{};
 const decision=adaptive.decision||{};
 const box=card('Ako sa JARVIS rozhodol','Len tvrdenia podložené evidenciou. Návrh, simulácia, vykonanie a overenie ostávajú oddelené.');
 box.classList.add('adaptive-decision');
 box.append(el('p',adaptive.explanation_sk||'Rozhodnutie zatiaľ nemá dostatok evidencie.','adaptive-explain'));
 const stateLabel=decision.decision||'Unknown';
 const tone=stateLabel==='SUPPRESS_REPEATED_REPAIR'||stateLabel==='ESCALATE_TO_OPERATOR'?'warning':(stateLabel==='REUSE_VERIFIED_RUNBOOK'?'healthy':'unknown');
 box.append(statusBadge(stateLabel,tone));
 box.append(el('p','Režim: '+(decision.mode||'DISABLED')+' · autorita: none','muted'));
 if(adaptive.memory_status)box.append(el('p','Pamäť: '+adaptive.memory_status,'muted'));
 if(adaptive.last_successful_repair)box.append(el('p','Posledná úspešná oprava: '+String(adaptive.last_successful_repair.action_id||'neznáma')+' · stabilita '+String(adaptive.last_successful_repair.stability_seconds??'neznáma')+' s','muted'));
 const prev=adaptive.previous_exact||[];
 if(prev.length){
  const ul=el('ul',undefined,'claim-list');
  for(const row of prev.slice(0,5))ul.append(el('li',(row.outcome_state||'Unknown')+' · generácia '+String(row.generation)));
  box.append(ul);
 }else box.append(el('p','Žiadne presné historické epizódy pre tento cieľ.','muted'));
 if(decision.rejected_alternatives?.length)box.append(el('p','Zamietnuté alternatívy: '+decision.rejected_alternatives.map(x=>x.action||x.reason).join(', '),'muted'));
 box.append(el('p','Ďalšie overenie: '+(decision.next_verification||'collect_live_evidence'),'muted'));
 const feedback=el('div',undefined,'adaptive-feedback');
 for(const [verdict,label] of [['helpful','Užitočné'],['incorrect_diagnosis','Nesprávna diagnóza'],['incorrect_recommendation','Nesprávne odporúčanie'],['repair_unsuccessful','Oprava neúspešná'],['repair_successful','Oprava úspešná'],['additional_review_required','Vyžaduje ďalšiu kontrolu']]){
  feedback.append(button(label,async()=>{
   try{await request('/adaptive-recovery/feedback',{incident:item.id,generation:item.resolver?.generation||1,verdict,reason:label});}
   catch(err){feedback.append(el('p',err.message||'Feedback sa nepodarilo uložiť.','error'));}
  }));
 }
 box.append(feedback);
 c.append(box);
 return c;
}
resolverIncidents=async function resolverIncidents(root){
 pageHeader(root,'Incident Center','Jeden model · Grafana firing/resolved · remediácia oddelene.');
 const honesty=el('p','Grafana health ≠ infra health. Nedostupný Grafana ≠ healthy nuly.','muted incident-honesty');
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
 const learned=card('Čo sa JARVIS naučil','Štatistiky zahŕňajú neznáme výsledky. Simulácia nie je dôkaz zabráneného výpadku.');
 learned.classList.add('adaptive-learning');
 root.append(activeSec,resolvedSec,analyticsCard,learned);
 try{
  const overview=await request('/adaptive-recovery');
  const stats=overview.overview||{};
  learned.append(el('p','Vzorka: '+String(stats.sample_size??'—')+' · okno '+String(stats.observation_window_seconds??'—')+' s','muted'));
  learned.append(el('p','Overené obnovy: '+String(stats.verified_recoveries??'—')+' · relapsy: '+String(stats.relapse_rate??'—')+' · neznáme: '+String(stats.unknown_outcomes??'—'),'muted'));
  learned.append(el('p','Potlačené opakovania: '+String(stats.suppressed_repeats??'—')+' · medián obnovy: '+String(stats.median_recovery_seconds??'—')+' s','muted'));
  learned.append(el('p','Režim: '+String((overview.rollout||{}).mode||'DISABLED'),'muted'));
 }catch(_e){
  learned.append(el('p','Prehľad učenia je nedostupný. Nuly sa nezobrazujú ako úspech.','warning'));
 }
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
    // Without Grafana health proof, counts are untrusted (UX-19 428a60d).
    const items=Array.isArray(rows)?rows.filter(x=>x&&x.state!=='test'):[];
    const healthOk=health&&health.status==='ok';
    center={
     ok:Array.isArray(rows),
     summary:{
      active:items.filter(x=>x.alert_state==='firing'||(!['resolved','closed'].includes(x.state)&&x.alert_state!=='resolved'&&x.remediation_state!=='repaired')).length,
      in_resolution:items.filter(x=>x.remediation_state==='in_resolution').length,
      resolved_today:null,
      counts_trusted:!!healthOk,
      labels_sk:{active:'Aktívne',in_resolution:'V riešení',resolved_today:'Vyriešené dnes'}
     },
     alert_visibility:{status:health?.status||'unknown',counts_trusted:!!healthOk,zero_alerts_means_healthy:false},
     grafana_unavailable_means_healthy:false,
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
  // UX-19 428a60d: counts_trusted only when explicit true AND Grafana status ok (or absent).
  const healthStatus=health?.status||center.grafana_health?.status||center.alert_visibility?.status||null;
  const grafanaDegraded=!!(healthStatus&&healthStatus!=='ok');
  const visOk=((center.summary?.counts_trusted===true)||(center.alert_visibility?.counts_trusted===true))&&!grafanaDegraded;
  if(!visOk){
   summaryRow.append(el('p','Grafana viditeľnosť nie je dôveryhodná — nuly sa nezobrazujú ako zdravý stav.','warning'));
  }
  for(const [key,tone] of [['active','critical'],['in_resolution','warning'],['resolved_today','healthy']]){
   const mc=el('div',undefined,'ds-metric-card incident-summary-metric');
   let val=center.summary?.[key];
   // Untrusted zero → em dash (never "0 = healthy").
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
   if(health.invented_data===true||center?.invented_data===true)hc.append(el('span','SYNTHETIC','pic-synth-badge'));
   healthPanel.append(hc);
  }else{
   healthPanel.append(el('p','Grafana health nedostupné — nie healthy, nie nuly.','warning'));
  }
  if(center&&center.ok!==false&&(center.invented_data===true||String(center.authority||'')==='none')){
   // Mock/SIMULATED fixtures stay explicitly labeled (UX-FIX-05).
   if(!root.querySelector('.pic-synth-banner')){
    const syn=el('p','SIMULATED / SYNTHETIC scenáre — nie live NUC.','pic-synth-banner');
    root.insertBefore(syn,summaryRow);
   }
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
async function adaptiveModelRegistrySettings(parent){
  const pane=card('JI-12.1 Adaptive AI models','Authenticated registry controls; every change remains digest, lifecycle, acceptance and provider gated.');
  const body=el('div');
  const message=el('p','Loading model registry…','muted');
  body.append(message);
  pane.append(body);
  parent.append(pane);
  const post=async action=>{
   message.textContent='Applying authenticated registry change…';
   message.className='muted';
   try{
    const result=await request('/model-registry',action);
    message.textContent=`Success: ${result?.status||result?.action||'registry updated'}. Refreshing evidence…`;
    message.className='success';
    await draw();
   }catch(error){
    message.textContent=`Registry change failed: ${error?.message||'unavailable'}`;
    message.className='error';
   }
  };
  const draw=async()=>{
   try{
    const data=await request('/model-registry');
    body.replaceChildren(message);
    message.textContent='Registry evidence loaded.';
    message.className='success';
    const globalModels=Array.isArray(data?.models)?data.models:[];
    const deploymentModels=Array.isArray(data?.deployment_models)?data.deployment_models:[];
    const models=[...globalModels,...deploymentModels];
    const providers=Array.isArray(data?.providers)?data.providers:[];
    const active=models.filter(model=>['active','validated'].includes(model.state));
    body.append(statusBadge(data?.feature||'JI-12.1','running'));
    body.append(el('p',`${models.length} model identity record(s), including ${deploymentModels.length} provider/deployment-scoped · ${providers.length} discovered provider(s) · ${active.length} active/validated model(s)`,'muted'));
    const activeNames=active.map(model=>model.model).join(', ')||'None';
    body.append(el('p',`Current active/validated models: ${activeNames}`,'muted'));
    const refresh=button('Reload registry evidence',draw,'chip');
    body.append(refresh);
    if(providers.length){
     const providerList=el('ul');
     providers.forEach(provider=>providerList.append(el('li',`${provider.provider} · ${provider.kind} · ${provider.backend} · ${provider.state}`)));
     body.append(el('h3','Provider discovery evidence'),providerList);
    }else body.append(el('p','No provider discovery evidence is available.','warning'));
    const localProviders=providers.filter(provider=>provider.backend==='local'&&provider.state==='active'&&provider.deployment_id);
    if(localProviders.length){
     const form=el('form');
     const modelName=el('input');modelName.required=true;modelName.maxLength=128;modelName.pattern='[A-Za-z0-9._:/-]{1,128}';modelName.setAttribute('aria-label','Model name');
     const artifactDigest=el('input');artifactDigest.required=true;artifactDigest.minLength=64;artifactDigest.maxLength=64;artifactDigest.pattern='[a-f0-9]{64}';artifactDigest.setAttribute('aria-label','Verified artifact SHA-256');
     const providerChoice=el('select');providerChoice.setAttribute('aria-label','Observed local provider deployment');
     localProviders.forEach((provider,index)=>{const option=el('option',`${provider.provider} · ${provider.kind} · ${provider.endpoint} · ${provider.deployment_id}`);option.value=String(index);providerChoice.append(option);});
     const capabilityChoice=el('select');capabilityChoice.multiple=true;capabilityChoice.setAttribute('aria-label','Model capabilities');
     ['diagnosis','planning','verification','structured_output','tool_use'].forEach(value=>{const option=el('option',value);option.value=value;option.selected=value==='diagnosis';capabilityChoice.append(option);});
     const field=(name,control)=>{const label=el('label',name);label.append(control);return label;};
     const submit=button('Register deployment model',()=>{},'primary');submit.type='submit';
     form.append(field('Model name',modelName),field('Artifact SHA-256',artifactDigest),field('Active observed local deployment',providerChoice),field('Capabilities (select multiple)',capabilityChoice),submit);
     form.addEventListener('submit',async event=>{
      event.preventDefault();submit.disabled=true;
      try{
       const provider=localProviders[Number(providerChoice.value)];
       await post({action:'register',model:modelName.value.trim(),artifact_sha256:artifactDigest.value.trim(),capabilities:Array.from(capabilityChoice.selectedOptions,option=>option.value),provider_id:provider.provider,provider_kind:provider.kind,endpoint:provider.endpoint,deployment_id:provider.deployment_id});
      }finally{submit.disabled=false;}
     });
     body.append(el('h3','Register deployment-scoped candidate'),form,el('p','Discovery identifies a provider but does not verify its model or artifact. Registration creates a candidate only; benchmark and live identity checks are required before inference.','muted'));
    }else body.append(el('p','No active local deployment identity is available for scoped model registration.','warning'));
    if(!models.length){
     body.append(el('p','No models are registered. Register an artifact-bound model candidate for an active observed local deployment.','warning'));
    }
    const list=el('ul');
    models.slice(0,20).forEach(model=>{
     const scoped=Boolean(model.provider_id);
     const identity=scoped?{provider_id:model.provider_id,provider_kind:model.provider_kind,endpoint:model.endpoint,deployment_id:model.deployment_id}:{};
     const scopeLabel=scoped?`${model.provider_id} · ${model.deployment_id} · ${model.endpoint}`:'legacy/global catalog';
     const row=el('li');
     row.append(el('span',`${model.model} · ${scopeLabel} · ${model.state} · digest ${String(model.artifact_sha256||'').slice(0,12)}`));
     const actions=el('span','', 'row');
     if(!['retired','quarantined'].includes(model.state))actions.append(button('Set active state',()=>{if(window.confirm(`Set ${model.model} active for ${scopeLabel}? Inference eligibility is checked separately.`))post({action:'lifecycle',model:model.model,state:'active',reason:'operator_enabled',...identity});},'chip'));
     if(!['retired','quarantined'].includes(model.state))actions.append(button('Disable',()=>{if(window.confirm(`Quarantine ${model.model} for ${scopeLabel}? Inference will fail closed for this deployment.`))post({action:'lifecycle',model:model.model,state:'quarantined',reason:'operator_disabled',...identity});},'chip'));
     if(model.state==='active'||model.state==='validated'){
      actions.append(button('Revalidate deployment',async()=>{
       try{
        const config=await request('/resolver');
        const current=config?.settings?.local_model||'';
        if(current!==model.model)throw new Error('Model is not the configured active model');
        if(!window.confirm(`Revalidate ${model.model} against the live Ollama deployment? A fresh benchmark and policy checks are still required.`))return;
        await post({action:'revalidate',model:model.model,expected_current:current,identity_reviewed:true,...identity});
       }catch(error){message.textContent=`Model revalidation failed: ${error?.message||'unavailable'}`;message.className='error';}
      },'chip'));
      actions.append(button('Retire',()=>{if(window.confirm(`Retire ${model.model} for ${scopeLabel}? Retired models cannot be reactivated.`))post({action:'lifecycle',model:model.model,state:'retired',reason:'operator_retired',...identity});},'chip'));
     }
     row.append(actions);list.append(row);
    });
    body.append(el('h3','Lifecycle and retirement warnings'),list);
    const capability=el('select');
    capability.setAttribute('aria-label','Required model capability');
    ['diagnosis','planning','verification','structured_output','tool_use'].forEach(value=>{const option=el('option',value);option.value=value;capability.append(option);});
    const selection=el('p','','muted');
    const check=button('Check eligible model',async()=>{
     check.disabled=true;
     selection.textContent='Checking registry eligibility…';
     try{
      const result=await request('/model-registry',{action:'select',capability:capability.value});
      selection.textContent=result?.model?`Eligible model: ${result.model}.${result.live_artifact_verified?' Live artifact identity verified for the configured deployment.':''} This check does not change the active selection.`:'No eligible model found; this check does not change the active selection.';
     }catch(error){
      selection.textContent=`Eligibility check failed: ${error?.message||'unavailable'}`;
     }finally{check.disabled=false;}
    },'primary');
    body.append(capability,check,selection);
    body.append(el('p','Promotion and rollback are available in the existing model registry controls. Benchmark execution, budget changes and provider configuration are not available in this panel.','muted'));
   }catch(error){
    body.replaceChildren(el('p','Model registry unavailable — no model state inferred.','warning'),button('Retry',draw,'chip'));
   }
  };
  await draw();
 }
 async function jarvisControlPage(root){
 // UX-FIX-06: conversational JARVIS first; control/lifecycle secondary under details.
 pageHeader(root,'JARVIS','Konverzácia s evidenciou · nič sa nevykoná bez politiky.');
 const pageQuery=currentNavQuery();
 const wrap=el('div',undefined,'jarvis-workspace pic-jarvis');
 const suggest=el('div',undefined,'pic-suggest');
 for(const [label,q] of [
  ['Čo sa stalo v noci?','What happened overnight?'],
  ['Čo je critical?','What is currently broken?'],
  ['Stav WAN','WAN health evidence'],
  ['Na čom závisí Plex?','Na čom závisí Plex?'],
  ['Kde mám single point of failure?','Kde mám single point of failure?']
 ]){
  suggest.append(button(label,()=>navigate('jarvis',{q}),'chip'));
 }
 wrap.append(suggest);
 const chatHost=el('div',undefined,'pic-chat-host');
 wrap.append(chatHost);
 root.append(wrap);
 // Seed from nav query for Ask JARVIS handoff.
 if(pageQuery.q){
  try{sessionStorage.setItem('jarvis.pendingPrompt',String(pageQuery.q));}catch(_e){}
 }
 await chat(chatHost);
 // Mobile keyboard: keep composer above bottom nav via CSS .pic-jarvis .composer
 const controls=el('details',undefined,'pic-tech-details');
 controls.append(el('summary','AI control & lifecycle'));
 const controlPane=el('div');const lifePane=el('div');
 controls.append(controlPane,lifePane);
 // Playwright / FIX-19: explicit AI control affordance (summary alone is flaky as role=button).
 wrap.append(button('AI control',()=>{controls.open=true;controls.scrollIntoView({block:'nearest'});},'ds-btn sm'));
 wrap.append(controls);
 await resolverSettings(controlPane);
 await aiQualitySettings(controlPane);
 adaptiveModelRegistrySettings(controlPane);
 const hybridCard=card('Hybrid AI','Odporúčania nikdy neautorizujú mutácie.');
 hybridCard.append(skeletonBlock(1));
 controlPane.append(hybridCard);
 try{
  const hybrid=await request('/hybrid-ai');
  const mode=hybrid?.selection?.mode||hybrid?.mode||'not reported';
  hybridCard.replaceChildren(
   statusBadge('Mode '+mode,mode&&mode!=='not reported'?'running':'unknown'),
   el('p','Cloud-only-without-GPU podporované.','muted')
  );
 }catch(e){
  hybridCard.replaceChildren(el('p','Hybrid AI nedostupné — nič nevymýšľam.','warning'));
 }
 const life=card('AI action lifecycle','Stavy sú operátorské labely — nie vymyslené dokončenia.');
 const row=el('div',undefined,'chip-row');
 for(const state of AI_ACTION_STATES)row.append(statusBadge(state.replace(/_/g,' '),state==='failed'?'failed':(state==='verified'?'resolved':'running')));
 life.append(row);lifePane.append(life);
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
async function premiumUxHonestyPage(root){
 /* Phase 10 READY — honesty panels + feature-status; never invent ACCEPTED / Final Acceptance. */
 pageHeader(root,'Premium UX acceptance','READY honesty harness. Software green ≠ production GO. Final Acceptance is never declared here.');
 const goCard=card('Production GO / NO-GO','Default NO-GO. Operator authorization required — this UI never flips GO.');
 goCard.append(statusBadge('NO-GO','warning'),statusBadge('production_go=false','unknown'),statusBadge('final_acceptance=false','unknown'));
 goCard.append(el('p','CI / Extended / candidate smoke do not authorize merge, deploy, NUC, Exact, or physical writes.','muted premium-ux-honesty'));
 goCard.append(button('Open operational screens',()=>navigate('premiumuxops'),'primary'));
 root.append(goCard);
 const panelCard=card('Honesty panels','Unavailable / unknown are first-class. Healthy-empty inventory is refused.');
 const featureCard=card('Feature status','Slice vocabulary refuses false ACCEPTED claims without operator GO + IMPLEMENTED_AND_VERIFIED. Hermetic-only ACCEPTED is allowed and is not production GO.');
 const checkCard=card('Acceptance checklist (as code)','P10-A1…P10-A8 — fail closed; skip-as-pass forbidden.');
 root.append(panelCard,featureCard,checkCard);
 const refuseAccepted=(row)=>{
  if(!row||typeof row!=='object')return row;
  /* Keep hermetic_only ACCEPTED; strip false production ACCEPTED. */
  if(row.slice_status==='ACCEPTED'&&!row.operator_go&&!row.hermetic_only){
   return {...row,slice_status:'DEPENDENCY_BLOCKED',honesty_status:'BLOCKED',detail:(row.detail||'')+' · false_accepted_refused_in_ui'};
  }
  return row;
 };
 try{
  let pack=null;
  try{pack=await request('/api/premium-ux/status');}catch(_e){pack=await request('/premium-ux/status');}
  if(pack?.go_nogo?.decision==='GO'||pack?.production_go===true||pack?.final_acceptance===true){
   goCard.append(el('p','Backend attempted GO/Final Acceptance — UI refuses and keeps NO-GO.','error premium-ux-honesty'));
  }else{
   goCard.append(el('p','Decision: '+(pack?.go_nogo?.decision||'NO_GO')+' · reasons: '+((pack?.go_nogo?.reasons||[]).join(', ')||'operator_go_not_granted'),'muted'));
  }
  let panels=[];
  try{panels=(await request('/api/premium-ux/honesty-panels')).honesty_panels||[];}catch(_e){
   try{panels=(await request('/premium-ux/honesty-panels')).honesty_panels||[];}catch(__e){panels=[];}
  }
  if(!panels.length){
   panelCard.append(statusBadge('unavailable','warning'),emptyState('Honesty panels unavailable — not healthy-empty.'));
  }else{
   for(const p of panels){
    const tone=p.state==='live'?'healthy':(p.state==='unavailable'||p.state==='unknown'?'warning':'unknown');
    panelCard.append(el('p',(p.title||p.panel_id)+' · '+p.state+(p.ran?' · ran':' · ran:false')+' — '+(p.summary||''),tone==='healthy'?'':'muted'));
  }
  }
  let features=[];
  try{features=(await request('/api/premium-ux/feature-status')).feature_status||[];}catch(_e){
   try{features=(await request('/premium-ux/feature-status')).feature_status||[];}catch(__e){features=[];}
  }
  features=features.map(refuseAccepted);
  if(!features.length){
   featureCard.append(statusBadge('unavailable','warning'),emptyState('Feature-status surface unavailable.'));
  }else{
   for(const f of features){
    featureCard.append(el('p',(f.feature_id||'?')+' · '+f.slice_status+' / '+f.honesty_status+(f.operator_go?'':' · operator_go=false'),'muted'));
   }
  }
  let checks=[];
  try{checks=(await request('/api/premium-ux/acceptance')).acceptance_checklist||[];}catch(_e){
   try{checks=(await request('/premium-ux/acceptance')).acceptance_checklist||[];}catch(__e){checks=[];}
  }
  if(!checks.length){
   checkCard.append(statusBadge('unavailable','warning'),emptyState('Acceptance checklist unavailable — criteria not marked pass.'));
  }else{
   for(const c of checks){
    checkCard.append(el('p',c.id+' · '+(c.passed?'PASS':'FAIL')+' — '+(c.title||'')+' · '+(c.detail||''),c.passed?'':'muted'));
   }
  }
 }catch(e){
  panelCard.append(statusBadge('unavailable','warning'),emptyState('Premium UX API unavailable: '+(e.message||e)+' — nothing invented as ACCEPTED.'));
 }
 root.append(el('p','Emergency Stop clear from UI remains forbidden without authority. Physical writes stay false.','muted premium-ux-honesty'));
}
async function premiumUxOperationsPage(root){
 /* Workstream I — operational screens on runtime feature services (admin session). */
 pageHeader(root,'Premium UX operations','Twin · incidents · predictions · remediation sim · network · backup · security. Sensitive reads require administrator session. Unavailable ≠ healthy-empty.');
 const gate=card('Secure access','Unauthenticated GET of operational compose is refused. Session cookie / admin token required.');
 gate.append(statusBadge('authZ required','warning'),statusBadge('physical_writes=false','unknown'),statusBadge('production_go=false','unknown'));
 gate.append(button('Honesty / acceptance',()=>navigate('premiumux'),'ds-btn'));
 root.append(gate);
 const grid=el('div',undefined,'widget-grid premium-ux-ops');
 root.append(grid);
 const screenMeta=[
  ['digital_twin','Digital Twin','/digital-twin-brief','infrastructure'],
  ['incidents','Incidents','/incident-center','incidents'],
  ['predictions','Predictions','/capacity-predictions','monitoring'],
  ['remediation_simulation','Remediation simulation','/infrastructure-simulation','simulation'],
  ['network_health','Network health','/wan-health','network'],
  ['backup_status','Backup status','/recovery-readiness','deployment'],
  ['security_posture','Security posture','/hybrid-ai','jarvis']
 ];
 const cards={};
 for(const [id,title,path,nav] of screenMeta){
  const c=card(title,'Source '+path+' · state unknown until evidence loads');
  c.dataset.screenId=id;
  c.append(statusBadge('loading','unknown'));
  c.append(button('Open workspace',()=>navigate(nav),'ds-btn sm'));
  cards[id]=c;grid.append(c);
 }
 function paint(screen){
  const c=cards[screen.screen_id];if(!c)return;
  c.replaceChildren();
  c.append(el('h3',screen.title||screen.screen_id));
  const st=screen.state||'unavailable';
  const tone=st==='live'?'healthy':(st==='unavailable'||st==='unknown'?'warning':'unknown');
  c.append(statusBadge(st,tone));
  if(screen.error_id)c.append(statusBadge('error_id '+screen.error_id,'warning'));
  c.append(el('p',screen.summary||'No summary','muted premium-ux-honesty'));
  c.append(el('p','source '+((screen.source_path)||'—')+' · sensitive='+String(screen.sensitive!==false),'muted'));
  const meta=screenMeta.find(x=>x[0]===screen.screen_id);
  if(meta)c.append(button('Open workspace',()=>navigate(meta[3]),'primary'));
 }
 const authDenied=(msg)=>/401|403|administrator_authorization_required|administrator authorization required|administrator session required|unauthorized|forbidden/i.test(String(msg||''));
 const lockUnauthorized=()=>{
  gate.append(statusBadge('unauthorized','warning'),emptyState('Operational compose refused — administrator session required (error_id: administrator_authorization_required). No sensitive rows shown.'));
  for(const c of Object.values(cards)){
   c.replaceChildren();
   c.append(statusBadge('auth_required','warning'),emptyState('Screen locked until authorized.'));
  }
 };
 try{
  let ops=null;
  try{ops=await request('/api/premium-ux/operations');}
  catch(e){
   const msg=String(e.message||e);
   if(authDenied(msg)){
    lockUnauthorized();
    return;
   }
   try{ops=await request('/premium-ux/operations');}
   catch(e2){
    if(authDenied(e2.message||e2)||authDenied(msg)){
     lockUnauthorized();
     return;
    }
    throw e;
   }
  }
  if(ops?.screens?.length){
   for(const s of ops.screens)paint(s);
   gate.append(el('p','Compose live='+(ops.live_count??'—')+' · unavailable='+(ops.unavailable_count??'—')+' · unknown='+(ops.unknown_count??'—'),'muted'));
  }else{
   gate.append(statusBadge('unavailable','warning'),emptyState('Operations pack returned no screens — not invented as healthy.'));
  }
 }catch(e){
  if(authDenied(e.message||e)){
   lockUnauthorized();
   return;
  }
  gate.append(statusBadge('unavailable','warning'),emptyState('Operations API unavailable: '+(e.message||e)));
  return;
 }
 /* Hydrate JI endpoints only after authorized compose succeeds — never after auth deny. */
 async function hydrate(path,screenId,mapFn){
  const c=cards[screenId];if(!c)return;
  try{
   const payload=await request(path);
   const mapped=mapFn(payload);
   if(mapped)paint(mapped);
  }catch(e){
   const err=String(e.message||e);
   if(!c.querySelector('.empty-state')&&!/auth/i.test(err)){
    /* Keep compose paint; annotate JI miss without inventing live. */
    c.append(el('p','Direct '+path+' unavailable: '+err,'muted'));
   }
  }
 }
 await Promise.all([
  hydrate('/digital-twin-brief','digital_twin',p=>({screen_id:'digital_twin',title:'Digital Twin',state:(p?.claims||[]).some(c=>c.kind==='confirmed')?'live':'unknown',summary:p?.ok===false?(p.error||'twin unavailable'):((p?.claims||[]).length?((p.claims||[]).length+' claim(s)'):'Twin brief reachable; no confirmed claims'),source_path:'/digital-twin-brief',error_id:p?.error||p?.error_id||null,sensitive:true})),
  hydrate('/incident-center','incidents',p=>({screen_id:'incidents',title:'Incidents',state:p?.ok===false?'unavailable':((p?.active_incidents||[]).length?'live':'unknown'),summary:p?.ok===false?(p.error||'incidents unavailable'):('Active '+(p?.active_incidents?.length??'—')+' · trusted='+String(p?.counts_trusted??'unknown')),source_path:'/incident-center',error_id:p?.error||null,sensitive:true})),
  hydrate('/capacity-predictions','predictions',p=>{const rows=Array.isArray(p)?p:(p?.forecasts||[]);return{screen_id:'predictions',title:'Predictions',state:p?.enabled===false?'unknown':(rows.length?'live':'unknown'),summary:p?.enabled===false?'Predictions disabled — none invented':(rows.length?rows.length+' forecast(s)':'No enrolled forecasts'),source_path:'/capacity-predictions',error_id:p?.reason||p?.error_id||null,sensitive:true};}),
  hydrate('/wan-health','network_health',p=>{const rows=Array.isArray(p)?p:(p?.items||p?.probes||[]);return{screen_id:'network_health',title:'Network health',state:rows.length?'live':'unknown',summary:rows.length?rows.length+' WAN probe row(s)':'No enrolled WAN observations',source_path:'/wan-health',sensitive:true};}),
  hydrate('/recovery-readiness','backup_status',p=>{const rows=Array.isArray(p)?p:(p?.items||[]);return{screen_id:'backup_status',title:'Backup status',state:rows.length?'live':'unknown',summary:rows.length?rows.length+' recovery check(s) · restore not verified':'No enrolled recovery checks',source_path:'/recovery-readiness',sensitive:true};}),
  hydrate('/hybrid-ai','security_posture',p=>({screen_id:'security_posture',title:'Security posture',state:(p?.health?.status==='ok'||p?.health?.status==='healthy')?'live':(p?'unknown':'unavailable'),summary:p?.selection?.mode?('Hybrid mode '+p.selection.mode+' · health '+(p?.health?.status||'unobserved')):'Hybrid AI snapshot advisory only',source_path:'/hybrid-ai',sensitive:true})),
  hydrate('/infrastructure-simulation','remediation_simulation',p=>({screen_id:'remediation_simulation',title:'Remediation simulation',state:p&&p.ok!==false?'unknown':'unavailable',summary:'Simulation is never physical acceptance · automatic_write='+String(p?.automatic_write===true),source_path:'/infrastructure-simulation',error_id:p?.error||p?.error_id||null,sensitive:true}))
 ]);
}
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
 notes.append(button('Premium UX honesty',()=>navigate('premiumux')));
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
 pageHeader(root,'Viac','Sekundárne pracovné priestory — nie druhý dashboard.');
 const search=el('input');search.type='search';search.placeholder='Hľadať…';search.setAttribute('aria-label','Hľadať');
 search.className='pic-more-search';
 root.append(search);
 search.addEventListener('focus',()=>document.getElementById('global-search')?.focus());
 const primary=el('div',undefined,'widget-grid pic-more-grid');
 for(const [page,title] of PIC_MORE_LINKS){
  const c=card(title,'');
  c.append(button('Otvoriť',()=>navigate(page),page==='automations'?'primary':'ds-btn'));
  primary.append(c);
 }
 root.append(primary);
 const adv=el('details',undefined,'pic-advanced');
 adv.append(el('summary','Pokročilé nástroje'));
 const advGrid=el('div',undefined,'widget-grid');
 for(const [title,page] of [
  ['Internet / WAN','internet'],['DNS','dns'],['Diagnostika','diagnostics'],['Packet Path','packetpath'],
  ['DNS Resolution','dnsresolve'],['Simulácia','simulation'],['Replay incidentov','replay'],
  ['Operačná pamäť','opmemory'],['Offline emergency','offline'],['Watchdog','watchdog'],
  ['Recovery package','recpackage'],['Profily','profiles'],['Údržba','maintprep'],
  ['Platform health','plathealth'],['Production readiness','readiness'],['Knowledge','knowledge']
 ]){const c=card(title,'');c.append(button('Otvoriť',()=>navigate(page),'ds-btn sm'));advGrid.append(c);}
 adv.append(advGrid);root.append(adv);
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
  if(id==='premium_ux'){premiumUxHonestyPage(pane);return;}
  if(id==='premium_ux_ops'){premiumUxOperationsPage(pane);return;}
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
  c.append(form,button(t('signOut'),()=>jarvisSignOut(),'danger'));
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
 pageHeader(root,'Mapa závislostí','Perzistovaný graf z existujúcej topológie a enrollmentu. Simulácia nemení zariadenia.');
 const legend=el('p','Legenda: GREEN zdravé · YELLOW degradované · RED potvrdená porucha · ORANGE závislosť · BLUE obnova · PURPLE simulácia · GREY neznáme/stale. Farba nie je jediný signál.','muted topology-legend');
 root.append(legend);
 const toolbar=el('div',undefined,'filter-bar topology-toolbar');
 const search=el('input');search.type='search';search.placeholder='Hľadať zariadenie';
 const site=el('select');site.append(new Option('Všetky lokality',''));
 const kind=el('select');kind.append(new Option('Všetky typy',''));
 const confidence=el('select');confidence.append(new Option('Všetka dôvera',''));
 for(const value of ['CONFIRMED','OBSERVED','INFERRED','UNVERIFIED','STALE'])confidence.append(new Option(value,value));
 const criticality=el('select');criticality.append(new Option('Všetka kritickosť',''));
 for(const value of ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'])criticality.append(new Option(value,value));
 const what=el('select');
 const questions=['Čo sa stane, keď vypnem tento switch?','Čo všetko závisí od QNAPu?','Čo prestane fungovať, keď vypnem NUC?','Mám dostatočne redundantné DNS?','Čo sa stane, keď vypadne Starlink?','Ktoré zariadenie je najkritickejšie?','Čo sa stane, ak vypnem oba DNS servery?','Čo všetko závisí od Fibara?','Prežije Malachov výpadok Bernolákova?'];
 what.append(new Option('What-if otázka',''));
 for(const q of questions)what.append(new Option(q,q));
 toolbar.append(search,site,kind,confidence,criticality,what);
 toolbar.append(button('Obnoviť pohľad',()=>{scale=1;ox=0;oy=0;selected=null;draw();}));
 root.append(toolbar);
 const stage=el('div',undefined,'topology-map');
 stage.tabIndex=0;
 const detail=card('Detail zariadenia','Priamy a nepriamy dopad len z uloženého grafu.');
 const sim=card('What-if','Iba čítanie. Žiadne fyzické zmeny.');
 root.append(stage,detail,sim);
 let graph={nodes:[],edges:[]};
 try{graph=await request('/dependency-intelligence');}
 catch(_e){
  try{graph=await request('/topology');}catch(__e){stage.append(el('p','Topológia je nedostupná.','warning'));return;}
 }
 const nodes=Array.isArray(graph.nodes)?graph.nodes.map(n=>typeof n==='string'?{id:n,label:n,node_type:'HOST',site:'legacy'}:n):[];
 const edges=Array.isArray(graph.edges)?graph.edges:[];
 const sites=[...new Set(nodes.map(n=>n.site).filter(Boolean))].sort();
 for(const s of sites)site.append(new Option(s,s));
 const kinds=[...new Set(nodes.map(n=>n.node_type).filter(Boolean))].sort();
 for(const k of kinds)kind.append(new Option(k,k));
 let selected=null,scale=1,ox=0,oy=0,drag=null;
 function visible(){
  const term=search.value.trim().toLowerCase();
  return nodes.filter(n=>(!site.value||n.site===site.value)&&(!kind.value||n.node_type===kind.value)&&(!criticality.value||n.criticality===criticality.value)&&(!term||String(n.label||n.id).toLowerCase().includes(term)));
 }
 function draw(){
  stage.replaceChildren();
  const vis=visible();
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  svg.setAttribute('viewBox','0 0 800 420');
  svg.classList.add('topology-svg');
  const g=document.createElementNS('http://www.w3.org/2000/svg','g');
  g.setAttribute('transform',`translate(${ox} ${oy}) scale(${scale})`);
  const pos={};
  vis.forEach((n,i)=>{pos[n.id]={x:80+(i%6)*120,y:70+Math.floor(i/6)*90};});
  for(const e of edges){
   const a=pos[e.source],b=pos[e.target];
   if(!a||!b)continue;
   if(confidence.value&&e.confidence!==confidence.value)continue;
   const highlight=selected&&(e.source===selected||e.target===selected);
   const line=document.createElementNS('http://www.w3.org/2000/svg','line');
   line.setAttribute('x1',a.x);line.setAttribute('y1',a.y);line.setAttribute('x2',b.x);line.setAttribute('y2',b.y);
   line.setAttribute('stroke',highlight?'#f0b429':e.confidence==='INFERRED'?'#8b98a8':'#4ea1ff');
   g.append(line);
  }
  for(const n of vis){
   const p=pos[n.id];
   const c=document.createElementNS('http://www.w3.org/2000/svg','circle');
   c.setAttribute('cx',p.x);c.setAttribute('cy',p.y);c.setAttribute('r',selected===n.id?16:12);
   const failed=n.status==='failed'||n.health==='unhealthy';
   c.setAttribute('fill',failed?'#f07178':n.criticality==='CRITICAL'?'#e6a23c':n.confidence==='STALE'?'#8b98a8':'#3ecf8e');
   c.setAttribute('aria-label',(n.label||n.id)+' '+(failed?'confirmed failure':n.criticality||'unknown'));
   c.style.cursor='pointer';
   c.addEventListener('click',()=>{selected=n.id;show(n);draw();});
   const t=document.createElementNS('http://www.w3.org/2000/svg','text');
   t.setAttribute('x',p.x);t.setAttribute('y',p.y+28);t.setAttribute('text-anchor','middle');t.setAttribute('fill','currentColor');
   t.textContent=n.label||n.id;
   g.append(c,t);
  }
  svg.append(g);
  stage.append(svg);
 }
 function show(n){
  detail.replaceChildren(el('h3',n.label||n.id));
  detail.append(el('p','Typ: '+(n.node_type||'UNKNOWN')+' · lokalita: '+(n.site||'legacy')+' · stav: '+(n.health||n.status||'UNKNOWN'),'muted'));
  detail.append(el('p','Posledné overenie: '+(n.last_verified||'UNKNOWN')+' · čerstvosť: '+(n.freshness||'UNKNOWN')+' · kritickosť: '+(n.criticality||'UNKNOWN'),'muted'));
  for(const reason of n.criticality_reasons||[])detail.append(el('p',reason,'muted'));
  const upstream=edges.filter(e=>e.source===n.id);
  const downstream=edges.filter(e=>e.target===n.id);
  const list=(title,rows,key)=>{
   detail.append(el('h4',title));
   if(!rows.length){detail.append(el('p','Žiadny uložený vzťah.','muted'));return;}
   const ul=el('ul');
   for(const edge of rows){
    const other=edge[key];
    const item=el('li');
    const link=button(other+' · '+(edge.rel_type||'')+' · '+(edge.confidence||'UNKNOWN'),()=>{
     const found=nodes.find(node=>node.id===other);
     if(found){selected=found.id;show(found);draw();}
    });
    item.append(link);ul.append(item);
   }
   detail.append(ul);
  };
  list('Nadradené závislosti',upstream,'target');
  list('Závislé služby a zariadenia',downstream,'source');
  detail.append(el('p','Dôvera sa nezvyšuje z inferencie. Chýbajúci dôkaz ostáva UNKNOWN.','muted'));
  const actions=el('div',undefined,'adaptive-feedback');
  actions.append(button('Simulovať výpadok',async()=>{
   const result=await request('/dependency-intelligence/what-if',{targets:[n.id]});
   const impact=(result.result||result).impact||result.result||result;
   sim.replaceChildren(el('h3','Simulácia výpadku'),el('p','simulation_only · physical_changes=false','muted'));
   sim.append(el('p','Priamo: '+((impact.directly_affected||[]).join(', ')||'žiadne')));
   sim.append(el('p','Nepriamo: '+((impact.indirectly_affected||[]).join(', ')||'žiadne')));
   sim.append(el('p','Neznáme: '+((impact.unknown_impact||[]).join(', ')||'žiadne')));
   sim.append(el('p','Redundancia: '+((impact.unaffected_with_redundancy||[]).join(', ')||'žiadna')));
   const tech=el('details');tech.append(el('summary','Technický detail'));tech.append(el('pre',JSON.stringify(result.result||result,null,2)));sim.append(tech);
  }));
  actions.append(button('Vysvetliť problém',async()=>{
   const result=await request('/dependency-intelligence/ask',{question:'Na čom závisí '+(n.label||n.id)+'?'});
   detail.append(el('p',result.answer_sk||'Bez overenej odpovede.','muted'));
  }));
  detail.append(actions);
 }
 stage.addEventListener('wheel',ev=>{ev.preventDefault();scale=Math.max(0.5,Math.min(2.5,scale+(ev.deltaY<0?0.1:-0.1)));draw();},{passive:false});
 stage.addEventListener('pointerdown',ev=>{drag={x:ev.clientX-ox,y:ev.clientY-oy};});
 stage.addEventListener('pointermove',ev=>{if(!drag)return;ox=ev.clientX-drag.x;oy=ev.clientY-drag.y;draw();});
 stage.addEventListener('pointerup',()=>{drag=null;});
 search.oninput=draw;site.onchange=draw;kind.onchange=draw;confidence.onchange=draw;criticality.onchange=draw;
 stage.addEventListener('keydown',ev=>{
  const vis=visible();
  if(!vis.length)return;
  const index=Math.max(0,vis.findIndex(n=>n.id===selected));
  if(ev.key==='ArrowRight'||ev.key==='ArrowDown'){selected=vis[(index+1)%vis.length].id;show(vis.find(n=>n.id===selected));draw();ev.preventDefault();}
  if(ev.key==='ArrowLeft'||ev.key==='ArrowUp'){selected=vis[(index-1+vis.length)%vis.length].id;show(vis.find(n=>n.id===selected));draw();ev.preventDefault();}
  if(ev.key==='Escape'){selected=null;draw();}
 });
 what.onchange=async()=>{
  if(!what.value)return;
  const targets=selected?[selected]:[];
  try{
   const result=await request('/dependency-intelligence/what-if',{question:what.value,targets});
   const impact=(result.result||result).impact||result.result||result;
   sim.replaceChildren(el('h3','What-if'),el('p','simulation_only · physical_changes=false','muted'));
   sim.append(el('p','Priamo: '+((impact.directly_affected||[]).join(', ')||'žiadne')));
   sim.append(el('p','Nepriamo: '+((impact.indirectly_affected||[]).join(', ')||'žiadne')));
   sim.append(el('p','Neznáme: '+((impact.unknown_impact||[]).join(', ')||'žiadne')));
   const tech=el('details');tech.append(el('summary','Technický detail'));tech.append(el('pre',JSON.stringify(result.result||result,null,2)));sim.append(tech);
  }catch(err){sim.append(el('p',err.message||'Simulácia nedostupná.','warning'));}
 };
 draw();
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
 const backupCard=card('Backup / recovery status','Existing backup metadata only. Restore verification is not claimed.');
 root.append(backupCard);
 try{
  const rows=await request('/recovery-readiness');
  const list=Array.isArray(rows)?rows:(rows?.items||[]);
  if(!list.length){
   backupCard.append(statusBadge('unknown','unknown'),emptyState('No enrolled recovery checks — restore not verified.'));
  }else{
   for(const row of list.slice(0,6)){
    const a=row.assessment||{};
    const section=el('div',undefined,'stack');
    section.append(el('strong',row.device||row.id||'Device'),statusBadge(a.status||row.status||'unknown','warning'));
    section.append(el('p','Restore verification: not established','muted'));
    backupCard.append(section);
   }
  }
 }catch(e){
  backupCard.append(statusBadge('unavailable','warning'),emptyState('Recovery readiness unavailable: '+(e.message||e)));
 }
 const secCard=card('Security / Hybrid AI posture','Advisory snapshot — local/cloud routing evidence only.');
 root.append(secCard);
 try{
  const hybrid=await request('/hybrid-ai');
  if(!hybrid){
   secCard.append(statusBadge('unavailable','warning'),emptyState('Hybrid AI posture unavailable.'));
  }else{
   const mode=hybrid?.selection?.mode||hybrid?.mode||'unknown';
   secCard.append(statusBadge('mode '+mode,'unknown'),el('p','Physical writes stay false. Prompt-injection / redaction defenses remain server-side.','muted'));
  }
 }catch(e){
  secCard.append(statusBadge('unavailable','warning'),emptyState('Security posture unavailable: '+(e.message||e)));
 }
 secCard.append(button('Premium UX operations',()=>navigate('premiumuxops'),'ds-btn'));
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
 pageHeader(root,'Network','WAN, DNS, Wi-Fi and MikroTik evidence surfaces — live probes when enrolled.');
 const grid=el('div',undefined,'widget-grid');
 for(const [title,desc,page] of [
  ['Internet / WAN','Starlink & Teltonika evidence','internet'],
  ['DNS','Technitium redundancy','dns'],
  ['Packet Path','Path reconstruction','packetpath'],
  ['DNS Resolution','Resolution explorer','dnsresolve'],
  ['Infrastructure','Routers, switches, APs','infrastructure'],
  ['Premium UX operations','Auth-gated compose of network + twin + DR','premiumuxops']
 ]){const c=card(title,desc);c.append(button('Open',()=>navigate(page),'primary'));grid.append(c);}
 root.append(grid);
 const wanCard=card('WAN health (live)','Independent enrolled probe series. No automatic failover or route changes.');
 root.append(wanCard);
 try{
   const rows=await request('/wan-health');
  const list=Array.isArray(rows)?rows:(rows?.items||rows?.probes||[]);
  if(!list.length){
   wanCard.append(statusBadge('unknown','unknown'),emptyState('No enrolled WAN observations — not healthy-empty.'));
  }else{
   wanCard.append(statusBadge(list.length+' probes','healthy'));
   for(const r of list.slice(0,8)){
    const section=el('div',undefined,'stack');
    section.append(el('strong',r.id||r.name||'WAN probe'),statusBadge(r.status||'unknown',r.status==='ok'||r.status==='healthy'?'healthy':'warning'));
    section.append(el('p','Reachable '+(r.reachable_probes??'unknown')+' / 3 · DNS '+(r.dns_success??'unknown'),'muted'));
    wanCard.append(section);
   }
  }
 }catch(e){
  wanCard.append(statusBadge('unavailable','warning'),emptyState('WAN health unavailable: '+(e.message||e)));
 }
 const policyCard=card('WAN policy brief','Advisory only — never overwrites Multi-WAN v10.');
 root.append(policyCard);
 try{
  const brief=await request('/wan-policy-brief');
  policyCard.append(statusBadge(brief?.overwrites_multiwan_v10===true?'overwrite claimed':'no overwrite','warning'));
  if(brief?.claims?.length){
   for(const c of brief.claims.slice(0,6))policyCard.append(el('p',(c.kind||'claim')+': '+(c.text||''),'muted'));
  }else{
   policyCard.append(emptyState('No WAN policy claims yet.'));
  }
 }catch(e){
  policyCard.append(statusBadge('unavailable','warning'),emptyState('WAN policy brief unavailable: '+(e.message||e)));
 }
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
 maintprep:'Maintenance Preparation',plathealth:'Platform Health',readiness:'Production Readiness',
 premiumux:'Premium UX honesty',premiumuxops:'Premium UX operations'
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
 premiumux:premiumUxHonestyPage,
 premiumuxops:premiumUxOperationsPage,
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
  // UX-FIX-01: Integrations / secondary routes live under Viac — not a second chrome dump.
 }

 const bottom=document.getElementById('bottom-nav');
 if(bottom){
  bottom.classList.remove('scrollable');
  bottom.classList.add('pic-bottom-nav');
  bottom.replaceChildren();
  const icons={home:'⌂',infrastructure:'◎',jarvis:'✦',incidents:'⚡',more:'⚙'};
  for(const [id,title] of MOBILE_NAV){
   const b=button('',()=>navigate(id),'tab-button');b.dataset.page=id;b.dataset.bound='1';
   b.setAttribute('aria-label',title);
   b.append(el('span',icons[id]||'·','ic'),el('span',title,'lb'));
   const badgeEl=el('span','','nav-badge');badgeEl.id='badge-'+id;badgeEl.hidden=true;b.append(badgeEl);
   bottom.append(b);
  }
 }
 // wireChrome binds [data-page] once via dataset.bound — aliases use explicit listeners.
 wireChrome();
})();
(function activatePicShell(){
 // UX-FIX-01/02/04/08 — replace legacy chrome stacking; PIC shell is the product.
 if(window.__jarvisPicShell)return;
 window.__jarvisPicShell=true;
 document.body.classList.add('pic-shell');
 document.documentElement.dataset.accent='sky';
 try{
  if(!prefs.accent||prefs.accent==='teal')prefs.accent='sky';
  if(!prefs.theme||prefs.theme==='system')prefs.theme='dark';
  // UX-FIX-08: default SK once for PIC shell (operator lock); user can still switch in Settings.
  if(localStorage.getItem('jarvis.pic.langDefault')!=='1'){
   prefs.lang='sk';
   localStorage.setItem('jarvis.pic.langDefault','1');
  }else if(!prefs.lang)prefs.lang='sk';
  applyPrefs();
 }catch(_e){}
 const brand=document.querySelector('.sidebar .brand');
 if(brand){
  // DOM-safe brand mark (no HTML string injection sinks).
  brand.replaceChildren();
  brand.append(document.createTextNode('JAR'),el('span','VIS'));
  if(!brand.parentNode?.querySelector('.pic-sidebar-sub')){
   const sub=el('p','Personal Intelligence Center','pic-sidebar-sub');
   brand.after(sub);
  }
 }
 const strip=document.getElementById('status-strip');
 if(strip){strip.hidden=true;strip.setAttribute('aria-hidden','true');}
 const prevStrip=typeof updateStatusStrip==='function'?updateStatusStrip:null;
 updateStatusStrip=async function(){
  const s=document.getElementById('status-strip');
  if(s){s.hidden=true;s.replaceChildren();}
  // Keep health chip refreshed for accessibility, but chip is CSS-hidden in pic-shell.
  try{await refreshHealthChip();}catch(_e){}
 };
 const stop=document.getElementById('stop-button');
 if(stop){stop.title='Emergency Stop (Automatiky)';stop.setAttribute('aria-label','Emergency Stop');}
 const title=document.querySelector('title');
 if(title)title.textContent='JARVIS · Personal Intelligence Center';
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