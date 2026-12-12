/* Production UI/UX overhaul — overrides + new workspaces (loaded after core). */
const INCIDENT_PHASES=['detected','diagnosing','planning','resolving','verifying','rolling_back','resolved','requires_attention'];
const DEVICE_CATALOG=[
 {id:'ccr2004',name:'MikroTik CCR2004',category:'Router',location:'Core',network:'LAN/WAN',healthKey:'wan',ops:['network'],integrations:['mikrotik'],remediation:'enrolled'},
 {id:'crs310',name:'MikroTik CRS310',category:'Switch',location:'Core',network:'LAN',healthKey:'topology',ops:['network'],integrations:['mikrotik'],remediation:'enrolled'},
 {id:'crs328',name:'MikroTik CRS328',category:'Switch',location:'Access',network:'LAN',healthKey:'topology',ops:['network'],integrations:['mikrotik'],remediation:'enrolled'},
 {id:'starlink',name:'Starlink',category:'WAN',location:'Uplink',network:'WAN',healthKey:'wan',ops:['network'],integrations:['starlink'],remediation:'observe'},
 {id:'teltonika',name:'Teltonika 5G',category:'WAN',location:'Uplink',network:'WAN',healthKey:'wan',ops:['network'],integrations:['teltonika'],remediation:'observe'},
 {id:'technitium',name:'Technitium DNS',category:'DNS',location:'Services',network:'LAN',healthKey:'dns',ops:['dns'],integrations:['technitium'],remediation:'enrolled'},
 {id:'zyxel',name:'Zyxel access points',category:'Wi-Fi',location:'Access',network:'WLAN',healthKey:'wifi',ops:['network'],integrations:['zyxel'],remediation:'observe'},
 {id:'qnap',name:'QNAP',category:'Storage',location:'Services',network:'LAN',healthKey:'nas',ops:['storage'],integrations:['qnap'],remediation:'observe'},
 {id:'nuc',name:'Ubuntu NUC',category:'Compute',location:'Core',network:'LAN',healthKey:'platform',ops:['ubuntu'],integrations:['ssh'],remediation:'enrolled'},
 {id:'rpi',name:'Raspberry Pi',category:'Compute',location:'Edge',network:'LAN',healthKey:'platform',ops:['ubuntu'],integrations:['ssh'],remediation:'observe'},
 {id:'fibaro',name:'Fibaro HC3',category:'Smart Home',location:'Home',network:'LAN',healthKey:'smarthome',ops:['overview'],integrations:['fibaro'],remediation:'observe'},
 {id:'cloudflare',name:'Cloudflare',category:'Edge DNS',location:'Cloud',network:'Internet',healthKey:'dns',ops:['dns'],integrations:['cloudflare'],remediation:'observe'},
 {id:'grafana',name:'Grafana',category:'Observability',location:'Services',network:'LAN',healthKey:'platform',ops:['overview'],integrations:['grafana'],remediation:'observe'},
 {id:'prometheus',name:'Prometheus',category:'Observability',location:'Services',network:'LAN',healthKey:'platform',ops:['overview'],integrations:['prometheus'],remediation:'observe'}
];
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
const NAV_GROUPS=[
 {title:'Operations',items:[['home','Overview'],['infrastructure','Infrastructure'],['incidents','Incidents'],['automations','Automatic Resolving']]},
 {title:'Intelligence',items:[['jarvis','JARVIS AI'],['knowledge','Knowledge Base'],['approvals','Automation History']]},
 {title:'Management',items:[['integrations','Integrations'],['deployment','Deployment'],['settings','Settings']]}
];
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
 for(const item of searchCatalog()){
  if(!fuzzyIncludes(item.hay+' '+item.title,q))continue;
  n++;
  const b=button(item.title,()=>{into.hidden=true;onPick?.();item.run();},'cmd-item');
  b.append(el('span',item.kind,'cmd-meta'));
  into.append(b);
  if(n>=14)break;
 }
 if(!n)into.append(el('p','No matching devices, incidents, settings or actions.','muted'));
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
const _navigate=navigate;
navigate=async function navigate(name,query){
 if(name==='dashboard'||name==='overview')name='home';
 if(name==='chat')name='jarvis';
 if(name==='operations')name='approvals';
 if(name==='ai')name='jarvis';
 navQuery=query&&typeof query==='object'?{...query}:{};
 return _navigate(name);
};
homePage=async function homePage(root){
 const results=await Promise.allSettled(['/health','/device-operations','/incidents','/budget','/resolver','/wan-health','/ready'].map((p,i)=>{
  if(p==='/ready')return fetchReadyMetrics();
  if(p==='/wan-health'||p==='/resolver')return request(p).catch(()=>null);
  return request(p);
 }));
 const values=results.map(x=>x.status==='fulfilled'?x.value:null);
 const open=values[2]?values[2].filter(x=>!['resolved','test'].includes(x.state)):[];
 const pending=values[1]?values[1].filter(x=>x.status==='pending'):[];
 const resolver=values[4];
 const ready=values[6];
 const hero=el('header',undefined,'hero');
 hero.append(el('div',prefs.workspace||'JARVIS','brand-hero'),el('h1',greetingName()),el('p',values[0]?.status==='ok'?t('operational'):'Application status unavailable.','lede'));
 if(open.length||pending.length||resolver?.settings?.emergency_stop){
  hero.append(el('p',`${open.length} incidents · ${pending.length} pending · ${resolver?.settings?.emergency_stop?'Emergency Stop ON':'resolving '+(resolver?.settings?.auto_mode||'unknown')}`,'attention-line'));
 }
 root.append(hero);
 const widgets=prefs.widgets?.length?prefs.widgets:defaults.widgets;
 const grid=el('div',undefined,'widget-grid');
 const put=(key,node)=>{if(widgets.includes(key)||['ai','wan','dns','deploy','repairs'].includes(key))grid.append(node);};
 if(widgets.includes('status')){const c=card('Infrastructure health');c.append(el('div',values[0]?.status==='ok'?'Operational':'Unavailable','metric '+(values[0]?.status==='ok'?'success':'error')),el('small','Agent reachability — device detail lives under Infrastructure'));grid.append(c);}
 if(widgets.includes('incidents')){const c=card('Active incidents');c.append(el('div',values[2]?String(open.length):'Unavailable','metric'),button('Open incidents',()=>navigate('incidents'),'primary'));grid.append(c);}
 {const c=card('Critical alerts');const crit=open.filter(x=>(x.event?.labels?.severity||x.severity||'').toString().toLowerCase().match(/critical|fatal|p1/));c.append(el('div',String(crit.length),'metric'),el('small','Severity-critical open incidents only'));grid.append(c);}
 {const c=card('Automatic resolving');const mode=resolver?.settings?.auto_mode;const stop=resolver?.settings?.emergency_stop;c.append(el('div',stop?'STOPPED':(mode||'Unknown'),'metric '+(stop?'error':'')),button('Automations',()=>navigate('automations')));grid.append(c);}
 {const c=card('AI providers');const mode=resolver?.settings?.ai_mode||'unknown';c.append(el('div',mode,'metric'),button('JARVIS control',()=>navigate('jarvis',{tab:'control'})));grid.append(c);}
 {const c=card('WAN health');const wan=values[5];c.append(el('div',wan?'Evidence loaded':'Unavailable','metric'),button('Open WAN',()=>navigate('internet')));grid.append(c);}
 {const c=card('DNS redundancy');c.append(el('div','Check DNS1/DNS2','metric'),button('Open DNS',()=>navigate('dns')));grid.append(c);}
 if(widgets.includes('approvals')){const c=card('Pending actions');c.append(el('div',values[1]?String(pending.length):'Unavailable','metric'),button('Approvals',()=>navigate('approvals'),'primary'));grid.append(c);}
 if(widgets.includes('budget')){const c=card('AI usage');c.append(el('div',values[3]?'$'+Number(values[3].monthly).toFixed(2):'Unavailable','metric'),button('Budgets',()=>navigate('budget')));grid.append(c);}
 {const c=card('Deployment status');const ver=ready?.agent_version||ready?.version||values[0]?.version||'Unknown';c.append(el('div',String(ver),'metric'),button('Deployment Center',()=>navigate('deployment')));grid.append(c);}
 {const c=card('Recent repairs');c.append(el('div','Knowledge','metric'),button('History',()=>navigate('knowledge')));grid.append(c);}
 root.append(grid);
 if(widgets.includes('quick')){
  const q=card('Quick actions','One-click starts a read-only diagnostic draft. Nothing executes until you send.');
  const row=el('div',undefined,'chip-row');
  for(const id of (prefs.quick||defaults.quick)){if(!ACTIONS[id])continue;row.append(button(ACTIONS[id].title,()=>openGuide(id),'chip'));}
  row.append(button('Ask JARVIS',()=>navigate('jarvis'),'chip primary'));
  row.append(button('Emergency Stop',()=>navigate('automations'),'chip danger'));
  q.append(row);root.append(q);
 }
 const customize=card('Overview layout','Choose which widgets stay on the landing page.');
 const row=el('div',undefined,'chip-row');
 for(const key of ['status','incidents','approvals','budget','quick']){
  const on=(prefs.widgets||defaults.widgets).includes(key);
  row.append(button((on?'✓ ':'')+key,()=>{
   const set=new Set(prefs.widgets||defaults.widgets);
   if(set.has(key))set.delete(key);else set.add(key);
   prefs.widgets=[...set];savePrefs();navigate('home');
  },'chip'+(on?' primary':'')));
 }
 customize.append(row,el('p','Detailed metrics stay in Grafana. This overview stays actionable.','muted'));
 root.append(customize);
 const failed=results.map((r,i)=>r.status==='rejected'?['Application','Operations','Incidents','Budget','Resolver','WAN','Ready'][i]+': '+(r.reason?.message||r.reason):null).filter(Boolean);
 if(failed.length)root.append(jsonDetails('Some live sources are unavailable',failed));
 updateStatusStrip();
};
infrastructurePage=async function infrastructurePage(root){
 head(root,'Infrastructure','Unified device inventory. Unavailable evidence stays unavailable.');
 const filterBar=el('div',undefined,'filter-bar');
 const q=el('input');q.type='search';q.placeholder='Filter devices…';q.value=navQuery.q||'';
 const group=el('select');
 for(const [v,t] of [['category','Category'],['location','Location'],['network','Network'],['health','Health'],['integration','Integration'],['remediation','Remediation']])group.append(new Option(t,v));
 group.value=navQuery.group||'category';
 filterBar.append(q,group);root.append(filterBar);
 const focus=navQuery.device;
 const grid=el('div',undefined,'device-grid');
 function draw(){
  grid.replaceChildren();
  const term=q.value.trim().toLowerCase();
  const buckets={};
  for(const d of DEVICE_CATALOG){
   if(term&&!fuzzyIncludes(`${d.name} ${d.category} ${d.location} ${d.network} ${d.integrations.join(' ')}`,term))continue;
   const key=group.value==='integration'?d.integrations[0]:group.value==='health'?d.healthKey:group.value==='remediation'?d.remediation:d[group.value]||'Other';
   (buckets[key]=buckets[key]||[]).push(d);
  }
  for(const [bucket,devices] of Object.entries(buckets)){
   const section=card(bucket);
   const wrap=el('div',undefined,'device-grid');
   for(const d of devices){
    const c=el('button',undefined,'card device-card');
    c.type='button';
    if(focus===d.id)c.style.borderColor='var(--accent)';
    c.append(el('div',d.name,'metric'),el('small',`${d.category} · ${d.location} · ${d.network}`),badge(d.remediation==='enrolled'?'Remediation eligible':'Observe only'));
    c.addEventListener('click',()=>showDeviceDetail(root,d));
    wrap.append(c);
   }
   section.append(wrap);grid.append(section);
  }
  if(!grid.children.length)empty(grid,'No devices match this filter.');
 }
 q.addEventListener('input',draw);group.addEventListener('change',draw);draw();
 root.append(grid);
 const tools=card('Live evidence panels');
 const row=el('div',undefined,'chip-row');
 for(const [label,page] of [['Topology','settings'],['WAN','internet'],['DNS','dns'],['Wi-Fi','settings'],['Smart Home','settings'],['Platform','plathealth']]){
  row.append(button(label,()=>navigate(page),'chip'));
 }
 tools.append(row);root.append(tools);
 if(focus){const d=DEVICE_CATALOG.find(x=>x.id===focus);if(d)showDeviceDetail(root,d);}
 else await topologySettings(root);
};
function showDeviceDetail(root,d){
 let panel=root.querySelector('[data-device-detail]');
 if(panel)panel.remove();
 panel=card(d.name,'Single device workspace');
 panel.dataset.deviceDetail='1';
 panel.append(
  el('p',`Status: live evidence via ${d.healthKey} panels · Connection: ${d.network} · Location: ${d.location}`),
  badge('Category '+d.category),
  el('p','Availability history, metrics and Grafana deep-links load from enrolled adapters when authorized.','muted'),
  el('h3','Supported operations')
 );
 const ops=el('div',undefined,'chip-row');
 for(const id of d.ops){if(ACTIONS[id])ops.append(button(ACTIONS[id].title,()=>openGuide(id),'chip'));}
 ops.append(button('Open incidents',()=>navigate('incidents'),'chip'));
 ops.append(button('Integrations',()=>navigate('integrations'),'chip'));
 panel.append(ops,el('p','Remediation: '+d.remediation,'muted'),el('p','Jira history appears on linked incidents when the Jira integration is connected.','muted'));
 root.prepend(panel);
 panel.scrollIntoView({behavior:'smooth',block:'start'});
}
resolverIncidents=async function resolverIncidents(root){
 head(root,'Incidents','Unified incident workspace from alert ingestion to resolution.');
 const filter=el('div',undefined,'filter-bar');
 const q=el('input');q.type='search';q.placeholder='Filter alert, device, Jira…';
 const phase=el('select');phase.append(new Option('All phases',''));
 for(const p of INCIDENT_PHASES)phase.append(new Option(p.replace(/_/g,' '),p));
 filter.append(q,phase);root.append(filter);
 const list=el('div');root.append(list);
 async function draw(){
  list.replaceChildren(skeletonPage());
  let rows=[];
  try{rows=await request('/incidents');}catch(e){list.replaceChildren(el('p',e.message,'error'));return;}
  list.replaceChildren();
  const term=q.value.trim().toLowerCase();
  const want=phase.value;
  let shown=0;
  for(const item of rows){
   if(['test'].includes(item.state))continue;
   const title=item.event?.labels?.alertname||item.id;
   const p=normalizeIncidentPhase(item);
   const jira=item.jira?.key||item.jira_key||item.event?.labels?.jira||'';
   const hay=`${title} ${item.id} ${p} ${jira} ${JSON.stringify(item.event?.labels||{})}`.toLowerCase();
   if(term&&!fuzzyIncludes(hay,term))continue;
   if(want&&p!==want)continue;
   shown++;
   const c=card(title);
   c.append(badge((item.event?.labels?.severity||item.severity||'unknown')+''),badge(p.replace(/_/g,' ')));
   c.append(phaseRail(p));
   c.append(el('p',item.resolver?.detail||item.summary||'No operator summary yet.','muted'));
   if(item.root_cause_candidates?.length)c.append(el('p','Root cause candidates available','muted'),jsonDetails('Root cause',item.root_cause_candidates));
   if(item.resolver){
    c.append(el('p',`AI diagnosis / planning attempts: ${item.resolver.attempts} · Grafana: ${item.resolver.grafana}`));
    c.append(jsonDetails('Evidence & journal',item.resolver_journal||[]));
   }
   const blockers=item.blocker||item.blocked_reason||item.resolver?.blocked_reason;
   if(blockers)c.append(el('p','Blocked: '+blockers,'error'),el('p','Resolve the blocker, then retry from Automations or Approvals.','muted'));
   if(jira)c.append(button('Open Jira '+jira,()=>toast('Jira deep-link opens when integration endpoint is configured.'),''));
   if(item.recurrence)c.append(el('p',`Recurrence: ${item.recurrence.occurrences} episodes`,'muted'));
   const tl=el('div',undefined,'timeline');
   for(const [label,ok] of [['Detected',true],['Diagnosing',!!item.resolver],['Planning',!!item.resolver?.detail],['Resolving',(item.resolver?.attempts||0)>0],['Verifying',item.resolver?.grafana==='recovered'||p==='verifying'||p==='resolved'],['Resolved',p==='resolved']]){
    const row=el('div',undefined,'timeline-item');row.append(el('strong',label),el('span',ok?' · recorded':' · pending','muted'));tl.append(row);
   }
   c.append(tl);
   list.append(c);
  }
  if(!shown)empty(list,'No incidents match this filter.');
 }
 q.addEventListener('input',()=>draw());phase.addEventListener('change',()=>draw());
 await draw();
}
async function jarvisControlPage(root){
 const wrap=el('div');
 head(wrap,'JARVIS AI Control Center','Hybrid AI routing, budgets, models and assistant — authorized APIs only.');
 const tabs=el('div',undefined,'tab-row');
 const panes={assistant:el('div'),control:el('div')};
 let tab=navQuery.tab==='control'?'control':'assistant';
 function show(next){
  tab=next;navQuery.tab=next;
  for(const b of tabs.querySelectorAll('button'))b.setAttribute('aria-selected',String(b.dataset.tab===tab));
  panes.assistant.hidden=tab!=='assistant';
  panes.control.hidden=tab!=='control';
 }
 const bAssist=button('Assistant',()=>show('assistant'));bAssist.dataset.tab='assistant';
 const bControl=button('AI control',()=>show('control'));bControl.dataset.tab='control';
 tabs.append(bAssist,bControl);
 wrap.append(tabs,panes.assistant,panes.control);
 root.append(wrap);
 await chat(panes.assistant);
 const banner=el('div',undefined,'assist-banner');
 banner.append(el('p','Assistant answers use enrolled diagnostics and safety policy. Direct arbitrary command execution is never offered.'));
 panes.assistant.prepend(banner);
 await resolverSettings(panes.control);
 await aiQualitySettings(panes.control);
 modelRegistrySettings(panes.control);
 const spend=card('Budgets & cloud spend');
 spend.append(button('Open AI budgets',()=>navigate('budget'),'primary'),button('Knowledge memory',()=>navigate('knowledge')));
 panes.control.append(spend);
 show(tab);
}
aiPage=async function aiPage(root){await jarvisControlPage(root);};
automationPage=async function automationPage(root){
 head(root,'Automations','Automatic resolving, safety restrictions and emergency stop.');
 const stopCard=card('Emergency stop','Immediately accessible for authorized operators. Blocks new resolver dispatches; does not cancel already dispatched work.');
 const stopBtn=button('Open Emergency Stop controls',async()=>{
  await resolverSettings(stopCard);
 },'danger');
 stopCard.append(stopBtn);root.append(stopCard);
 try{
  const data=await request('/resolver');
  const mode=card('Automatic resolving');
  const labels={safe:'Autonomous — mutation-enabled with verified rollback',full:'Automatic — mutation-enabled without automatic rollback',observe:'Monitoring Only — observation / diagnostics'};
  mode.append(el('div',labels[data.settings?.auto_mode]||data.settings?.auto_mode||'Unknown','metric'));
  mode.append(el('p','AI mode: '+(data.settings?.ai_mode||'unknown')));
  mode.append(el('p','Emergency Stop: '+(data.settings?.emergency_stop?'ON':'off'),data.settings?.emergency_stop?'error':'success'));
  mode.append(button('Change modes',()=>navigate('jarvis',{tab:'control'}),'primary'));
  root.append(mode);
  const rb=card('Rollback & approved adapters');
  for(const item of data.runbooks||[])rb.append(el('p',`${item.id} · ${item.execution_status} · rollback ${item.rollback_tested?'tested':'not tested'}`,'muted'));
  root.append(rb);
 }catch(e){root.append(el('p','Resolver automation state unavailable: '+e.message,'error'));}
 const snap=card('Scheduled jobs & active operations');
 snap.append(button('Load personal automation snapshot',async()=>{
  
  try{snap.append(jsonDetails('Automation snapshot',await request('/personal-automation',undefined,token)));}
  catch(err){toast(err.message);}
 },'primary'));
 snap.append(button('Pending approvals',()=>navigate('approvals')));
 root.append(snap);
 // preserve prior automation builder panel
 try{
  const token=(null);
  if(token){
   const data=await request('/personal-automation',undefined,token);
   root.append(jsonDetails('Automation builder evidence',data));
  }
 }catch(_){/* optional */}
};
integrationsPage=async function integrationsPage(root){
 head(root,'Integrations','Guided credential workflows. Stored secrets are never returned to the browser.');
 const wizard=card('Connection wizard');
 wizard.append(
  el('div',undefined,'wizard-steps'),
 );
 const steps=wizard.querySelector('.wizard-steps');
 for(const [i,label] of [['1','Choose integration'],['2','Enter credentials'],['3','Test connection'],['4','Capabilities']]){
  const s=el('span',`${i}. ${label}`,'wizard-step');if(i==='1')s.classList.add('current');steps.append(s);
 }
 wizard.append(el('p','Statuses: Not configured · Connected · Degraded · Authentication failed · Read-only · Remediation ready · Blocked','muted'));
 wizard.append(el('p','Help for each field appears beside the form. Validate with Test Connection before relying on remediation.','muted'));
 root.append(wizard);
 await integrationSettings(root);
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
 const cards=[['Installed version','—'],['Available version','—'],['Release SHA','—'],['Authorization','Admin token required'],['Last success','—']];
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
  const token=null;
  if(!token){toast('Administrator authorization required.');return;}
  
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
 head(root,'Settings','Organized preferences, safety and deployment. Use search to jump.');
 const search=el('input');search.type='search';search.placeholder='Search settings…';
 const nav=el('div',undefined,'settings-nav');
 const body=el('div');
 let current='general';
 const unsaved=el('span','','unsaved-dot');unsaved.hidden=true;
 const note=el('p','Track changes before saving server-side settings. Personal prefs save in this browser only.','muted');
 note.append(unsaved);
 root.append(search,nav,note,body);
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
  if(id==='network'){pane.append(el('p','Network and device panels'));const row=el('div',undefined,'chip-row');for(const [t,p] of [['Infrastructure','infrastructure'],['Internet','internet'],['DNS','dns'],['Topology','infrastructure']])row.append(button(t,()=>navigate(p),'chip'));pane.append(row);topologySettings(pane);return;}
  if(id==='notifications'){pane.append(card('Notifications','Alert routing remains server-enrolled. Use Integrations for Jira/notification credentials.'),button('Integrations',()=>navigate('integrations'),'primary'));return;}
  if(id==='security'||id==='administrator'||id==='authentication'){const c=card('Administrator account');
  c.append(el('p','Signed in as '+(typeof jarvisUser!=='undefined'&&jarvisUser?jarvisUser:'admin'),'muted'));
  const form=el('form',undefined,'stack');
  const cur=el('input');cur.type='password';cur.autocomplete='current-password';cur.required=true;
  const neu=el('input');neu.type='password';neu.autocomplete='new-password';neu.required=true;neu.minLength=12;
  const l1=el('label','Current password');l1.append(cur);
  const l2=el('label','New password');l2.append(neu);
  const save=el('button','Change password','primary');save.type='submit';form.append(l1,l2,save);
  form.addEventListener('submit',async e=>{e.preventDefault();
   try{await request('/auth/password',{current_password:cur.value,new_password:neu.value});toast('Password changed. Other sessions were revoked.');}
   catch(ex){toast(ex.message);}
  });
  c.append(form,button('Sign out',async()=>{await fetch('/auth/logout',{method:'POST',credentials:'same-origin'});authReady=false;jarvisCsrf='';showLogin();},'danger'));
  c.append(el('p','Machine integrations still use INFRAOPS_INTEGRATION_ADMIN_TOKEN. Browser sessions use HttpOnly cookies + CSRF.','muted'));
  pane.append(c);return;}
 }
 for(const s of SETTINGS_SECTIONS){
  const b=button(s.title,()=>show(s.id));b.dataset.id=s.id;nav.append(b);
 }
 search.addEventListener('input',()=>{
  const term=search.value.trim().toLowerCase();
  for(const b of nav.querySelectorAll('button')){
   const s=SETTINGS_SECTIONS.find(x=>x.id===b.dataset.id);
   b.hidden=!!(term&&s&&!fuzzyIncludes(s.title+' '+s.id,term));
  }
 });
 show('general');
};
Object.assign(PAGES,{
 home:'Overview',overview:'Overview',infrastructure:'Infrastructure',jarvis:'JARVIS AI',incidents:'Incidents',
 automations:'Automations',integrations:'Integrations',deployment:'Deployment',settings:'Settings',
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
 jarvis:jarvisControlPage,chat:jarvisControlPage,ai:jarvisControlPage,
 incidents:resolverIncidents,
 automations:automationPage,automation:automationPage,
 integrations:integrationsPage,
 deployment:deploymentPage,
 settings:resolverSettingsPage,
 more:morePage
});
const SIDEBAR_NAV=[
 ['home','Overview'],['infrastructure','Infrastructure'],['incidents','Incidents'],['jarvis','JARVIS AI'],
 ['automations','Automations'],['integrations','Integrations'],['deployment','Deployment'],['settings','Settings']
];
const MOBILE_NAV=[
 ['home','Overview'],['infrastructure','Infra'],['incidents','Incidents'],['jarvis','JARVIS'],['more','More']
];
(function rebuildNavigation(){
 const nav=document.getElementById('navigation');
 if(nav){
  nav.replaceChildren();
  const collapse=button('Collapse',()=>{
   document.getElementById('sidebar')?.classList.toggle('collapsed');
  },'nav-collapse');
  nav.append(collapse);
  nav.append(el('div','Workspace','nav-section'));
  for(const [id,title] of SIDEBAR_NAV){
   const b=button(title,()=>navigate(id),'nav-button');b.dataset.page=id;nav.append(b);
  }
 }
 const bottom=document.getElementById('bottom-nav');
 if(bottom){
  bottom.classList.add('scrollable');
  bottom.replaceChildren();
  for(const [id,title] of MOBILE_NAV){
   const b=button(title,()=>navigate(id),'tab-button');b.dataset.page=id;
   const badgeEl=el('span','','nav-badge');badgeEl.id='badge-'+id;badgeEl.hidden=true;b.append(badgeEl);
   bottom.append(b);
  }
 }
 wireChrome();
})();
// Replace global search handler
(function enhanceSearch(){
 const prev=document.getElementById('global-search');
 const results=document.getElementById('search-results');
 if(!prev||!results)return;
 const search=prev.cloneNode(true);
 prev.parentNode.replaceChild(search,prev);
 search.id='global-search';
 search.placeholder='Search devices, incidents, settings…  ⌘K';
 search.addEventListener('input',()=>renderSearchResults(search.value,results,()=>{search.value='';}));
 document.addEventListener('keydown',e=>{
  if(e.key==='/'&&!['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)&&!e.ctrlKey&&!e.metaKey){
   e.preventDefault();document.getElementById('global-search')?.focus();
  }
 });
 const stop=document.getElementById('stop-button');
 if(stop){
  const next=stop.cloneNode(true);stop.parentNode.replaceChild(next,stop);next.id='stop-button';
  next.addEventListener('click',()=>navigate('automations'));
 }
})();