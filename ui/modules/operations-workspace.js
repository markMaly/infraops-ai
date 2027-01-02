/* Intelligent operations workspace: personalized home, modes, search, SSE. */
(function(){
 const MODE_KEY='operations.workspace.mode';
 let workspaceCursor=0;
 let workspaceSource=null;
 let workspaceContext={incident:null,service:null,node:null,environment:'default',jira:null,plan:null};

 function workspaceMode(){
  const pref=(typeof prefs==='object'&&prefs.mode)?String(prefs.mode).toUpperCase():'SIMPLE';
  return ['SIMPLE','ADVANCED','NOC'].includes(pref)?pref:'SIMPLE';
 }
 function setWorkspaceMode(mode){
  if(typeof prefs==='object'){prefs.mode=mode;if(typeof savePrefs==='function')savePrefs();}
  persistWorkspacePreferences({mode:mode});
 }
 async function ensureWorkspaceCsrf(){
  try{
   const session=typeof fetchJarvisSession==='function'?await fetchJarvisSession():null;
   const body=session?session.body:await (await fetch('/auth/session',{credentials:'same-origin',cache:'no-store'})).json().catch(()=>({}));
   if(body&&body.csrf&&typeof jarvisCsrf!=='undefined')jarvisCsrf=body.csrf;
   if(typeof syncCsrfFromCookie==='function')syncCsrfFromCookie();
  }catch(_e){}
 }
 async function persistWorkspacePreferences(patch){
  try{
   await ensureWorkspaceCsrf();
   const current=await request('/operations-workspace/preferences');
   const next=Object.assign({},current.preferences||{},typeof prefs==='object'?prefs:{},patch||{});
   next.revision=current.revision;
   const saved=await request('/operations-workspace/preferences',next);
   if(saved&&saved.preferences&&typeof prefs==='object'){
    prefs.mode=saved.preferences.mode||prefs.mode;
    prefs.theme=saved.preferences.theme||prefs.theme;
    prefs.lang=saved.preferences.lang||prefs.lang;
    prefs.density=saved.preferences.density||prefs.density;
    if(typeof applyPrefs==='function')applyPrefs();
   }
   return saved;
  }catch(_e){return null;}
 }
 async function migrateLocalPreferences(){
  try{
   const local=JSON.parse(localStorage.getItem(typeof STORE==='string'?STORE:'infraops.workspace.v1')||'{}');
   await ensureWorkspaceCsrf();
   await request('/operations-workspace/migrate-preferences',{local:local});
   const remote=await request('/operations-workspace/preferences');
   if(remote&&remote.preferences&&typeof prefs==='object'){
    Object.assign(prefs,{
     name:remote.preferences.name||prefs.name,
     theme:remote.preferences.theme||prefs.theme,
     lang:remote.preferences.lang||prefs.lang,
     density:remote.preferences.density||prefs.density,
     landing:remote.preferences.landing||prefs.landing,
     mode:remote.preferences.mode||'SIMPLE'
    });
    if(typeof applyPrefs==='function')applyPrefs();
   }
  }catch(_e){}
 }
 let workspaceReconnect=null;
 function connectWorkspaceEvents(){
  if(typeof EventSource==='undefined')return;
  if(workspaceReconnect){clearTimeout(workspaceReconnect);workspaceReconnect=null;}
  if(workspaceSource){try{workspaceSource.close();}catch(_e){}}
  try{
   workspaceSource=new EventSource('/operations-workspace/events?cursor='+encodeURIComponent(String(workspaceCursor))+'&environment='+encodeURIComponent(String((workspaceContext&&workspaceContext.environment)||'default')));
   workspaceSource.addEventListener('snapshot',ev=>{
    try{const data=JSON.parse(ev.data);if(data&&data.cursor)workspaceCursor=data.cursor;}catch(_e){}
   });
   workspaceSource.addEventListener('heartbeat',ev=>{
    try{const data=JSON.parse(ev.data);if(data&&data.cursor)workspaceCursor=data.cursor;}catch(_e){}
   });
   workspaceSource.addEventListener('revoked',()=>{
    try{workspaceSource.close();}catch(_e){}
   });
   const refreshWorkspace=()=>{
    if(typeof view==='string'&&typeof navigate==='function'&&['home','overview','dashboard','jira','problems','timeline','resolutions'].includes(view))navigate(view);
   };
   for(const name of ['preference.changed','dashboard.configured','jira.knowledge_synced','incident.history_indexed','problem.recurring_detected','integration.health_changed','resolution.verified','resolution.failed','credential.rotated']){
    workspaceSource.addEventListener(name,ev=>{
     try{const data=JSON.parse(ev.data);if(data&&data.sequence)workspaceCursor=data.sequence;}catch(_e){}
     refreshWorkspace();
    });
   }
   workspaceSource.onerror=()=>{
    try{workspaceSource.close();}catch(_e){}
    workspaceSource=null;
    if(!workspaceReconnect)workspaceReconnect=setTimeout(()=>{workspaceReconnect=null;connectWorkspaceEvents();},15000);
   };
  }catch(_e){}
 }
 function modeSwitcher(root){
  const row=el('div',undefined,'ows-mode');
  row.setAttribute('role','group');
  row.setAttribute('aria-label','Workspace mode');
  for(const mode of ['SIMPLE','ADVANCED','NOC']){
   const b=button(mode,()=>{setWorkspaceMode(mode);navigate(mode==='NOC'?'home':view);});
   b.setAttribute('aria-pressed',String(workspaceMode()===mode));
   row.append(b);
  }
  root.append(row);
  const env=el('select');
  env.setAttribute('aria-label','Workspace environment');
  for(const name of ['default','lab','prod']){
   const option=el('option',name);
   option.value=name;
   if(name===(workspaceContext.environment||'default'))option.selected=true;
   env.append(option);
  }
  env.addEventListener('change',()=>{
   workspaceContext.environment=env.value;
   connectWorkspaceEvents();
   if(typeof navigate==='function')navigate(typeof view==='string'?view:'home');
  });
  root.append(env);
 }
 function kpi(label,value){
  const n=el('div',undefined,'ows-kpi');
  n.append(el('strong',value==null?'Unavailable':String(value)),el('span',label,'muted'));
  return n;
 }
 async function renderWorkspaceHome(root){
  root.classList.add('ows-home');
  if(workspaceMode()==='NOC')root.classList.add('ows-noc');
  head(root,'Operations workspace','Live operational summary from runtime evidence. Missing data stays unknown.');
  modeSwitcher(root);
  let summary=null;
  try{summary=await request('/operations-workspace?environment='+encodeURIComponent(workspaceContext.environment||'default'));}
  catch(err){
   root.append(el('p','Workspace summary unavailable: '+err.message,'ows-stale'));
   summary={preferences:{preferences:{}}};
   try{
    const prefsNow=await request('/operations-workspace/preferences?environment='+encodeURIComponent(workspaceContext.environment||'default'));
    summary.preferences=prefsNow;
   }catch(_e){}
  }
  const wrap=el('div',undefined,'ows-summary');
  wrap.append(el('h2',(summary.greeting_name?('Good day, '+summary.greeting_name+'.'):'Operations summary')));
  const kpis=el('div',undefined,'ows-kpis');
  kpis.append(
   kpi('Health',summary.health_statement),
   kpi('Active incidents',summary.active_incidents),
   kpi('Probable root causes',summary.probable_root_causes),
   kpi('Affected services',summary.affected_services),
   kpi('Recommended actions',summary.recommended_actions),
   kpi('Recurring problems',summary.recurring_problems)
  );
  wrap.append(kpis);
  const top=summary.highest_priority;
  const card=el('section',undefined,'ows-card');
  if(!top){
   card.append(el('p',summary.healthy?'No open incidents in current evidence.':'Priority incident unavailable.','ows-empty'));
  }else{
   card.append(el('h3','Highest priority: '+(top.title||top.id)));
   card.append(el('p','Affected: '+((top.affected||[]).join(', ')||'unknown')));
   card.append(el('p','Probable cause: '+(top.probable_cause||'unknown')));
   const hist=top.historical_evidence||{};
   card.append(el('p','Historical evidence: '+(hist.similar_incidents||0)+' similar incidents, '+(hist.verified_recoveries||0)+' independently verified recoveries. Classification: '+(hist.classification||'INSUFFICIENT_EVIDENCE')));
   if(top.ranking&&top.ranking.reasons)card.append(el('p','Why this is prioritized: '+top.ranking.reasons.join('; '),'muted'));
   card.append(el('p','Recommended action: '+(top.recommended_action||'diagnose')));
   const actions=el('div',undefined,'ows-actions');
   actions.append(button('Diagnose',()=>runWorkspaceAction({id:'diagnose_dns',state_changing:false,available:true,target:top.probable_cause||'dns'}),'primary'));
   actions.append(button('Request recovery approval',async()=>{
    try{
     const result=await request('/operations-workspace/resolve',{incident:top.id,request_id:'ui-'+top.id,phase:'begin'});
     toast(result.accepted?'Recovery request recorded. Execution stays approval-controlled.':'Recovery request refused: '+(result.reason||'denied'));
    }catch(err){toast(err.message);}
   }));
   actions.append(button('View impact',()=>navigate('topology')));
   actions.append(button('Show history',()=>navigate('jira')));
   actions.append(button('Ask JARVIS',()=>{workspaceContext.incident=top.id;navigate('jarvis');}));
   card.append(actions);
  }
  wrap.append(card);
  if(workspaceMode()!=='SIMPLE'){
   const adv=el('section',undefined,'ows-card');
   adv.append(el('h3','Resolution evidence'));
   const cand=((summary.resolution||{}).candidates||[])[0];
   adv.append(el('p',cand?((cand.action||'')+': '+(cand.reasoning||'')+' ['+(cand.confidence_classification||'UNKNOWN')+']'):'No ranked candidate.'));
   wrap.append(adv);
  }
  if((summary.jira||{}).freshness==='stale'||(summary.jira||{}).last_status==='unavailable'){
   wrap.append(el('p','Jira knowledge is stale or unavailable. Local resolving continues.','ows-stale'));
  }
  const fav=el('section',undefined,'ows-card');
  fav.append(el('h3','Favorites'));
  const favorites=((summary.preferences||{}).preferences||{}).favorite_services||[];
  fav.append(el('p',favorites.length?favorites.join(', '):'No favorite services yet.','muted'));
  const favInput=el('input');
  favInput.placeholder='Service name';
  favInput.setAttribute('aria-label','Favorite service');
  fav.append(favInput,button('Save favorite',async()=>{
   const name=String(favInput.value||'').trim();
   if(!name)return toast('Enter a service name.');
   await ensureWorkspaceCsrf();
   const current=await request('/operations-workspace/preferences?environment='+encodeURIComponent(workspaceContext.environment||'default'));
   const next=Object.assign({},current.preferences||{});
   next.favorite_services=[...new Set([...(next.favorite_services||[]),name])];
   next.revision=current.revision;
   await request('/operations-workspace/preferences?environment='+encodeURIComponent(workspaceContext.environment||'default'),next);
   navigate('home');
  }));
  wrap.append(fav);
  root.append(wrap);
 }
 async function runWorkspaceAction(action){
  try{
   const result=await request('/operations-workspace/diagnose?id='+encodeURIComponent(action.id||'diagnose_dns')+'&kind='+encodeURIComponent(action.target_kind||'technitium')+'&mode='+encodeURIComponent(workspaceMode()));
   toast(result.allowed?'Read-only diagnostic accepted.':'Action refused: '+(result.reason||'denied'));
  }catch(err){toast(err.message);}
 }
 async function simpleListPage(root,title,lede,loader){
  head(root,title,lede);
  modeSwitcher(root);
  try{
   const data=await loader();
   const card=el('section',undefined,'ows-card');
   card.append(el('pre',JSON.stringify(data,null,2)));
   root.append(card);
  }catch(err){root.append(el('p',err.message,'ows-stale'));}
 }
 async function resolutionsPage(root){
  await simpleListPage(root,'Resolutions','Ranked evidence-based candidates. Historical success never authorizes execution.',()=>request('/operations-workspace?environment='+encodeURIComponent(workspaceContext.environment||'default')));
 }
 async function problemsPage(root){
  await simpleListPage(root,'Problems','Recurring incidents from local history and Jira. Thresholds do not auto-create tickets.',()=>request('/operations-workspace/problems?environment='+encodeURIComponent(workspaceContext.environment||'default')));
 }
 async function jiraKnowledgePage(root){
  head(root,'Jira Knowledge','Read-only historical index. Closed tickets are not verified recoveries.');
  modeSwitcher(root);
  try{
   const data=await request('/operations-workspace/jira?environment='+encodeURIComponent(workspaceContext.environment||'default'));
   root.append(el('p','Freshness: '+((data.health||{}).freshness||'unknown')+' · indexed '+String((data.health||{}).indexed||0)));
   const list=el('div');
   for(const issue of data.issues||[]){
    const row=el('div',undefined,'ows-card');
    row.append(el('strong',issue.issue_key+' · '+(issue.summary||'')),el('p','Status: '+(issue.status||'unknown')+' · outcome: '+(issue.outcome_state||'unknown')));
    row.append(button('Ask JARVIS',()=>{workspaceContext.jira=issue.issue_key;navigate('jarvis');}));
    list.append(row);
   }
   if(!(data.issues||[]).length)list.append(el('p','No indexed Jira issues. Sync is read-only and stays empty until Jira is enabled.','ows-empty'));
   root.append(list);
   root.append(button('Synchronize now',()=>ensureWorkspaceCsrf().then(()=>request('/operations-workspace/jira/sync',{})).then(()=>navigate('jira')).catch(err=>toast(err.message))));
  }catch(err){root.append(el('p',err.message,'ows-stale'));}
 }
 async function timelinePage(root){
  await simpleListPage(root,'Timeline','Chronological incident, recommendation, execution, and verification events.',()=>request('/operations-workspace/timeline?environment='+encodeURIComponent(workspaceContext.environment||'default')));
 }
 if(typeof PAGES==='object'){
  PAGES.resolutions=PAGES.resolutions||'Resolutions';
  PAGES.problems=PAGES.problems||'Problems';
  PAGES.jira=PAGES.jira||'Jira Knowledge';
  PAGES.timeline=PAGES.timeline||'Timeline';
 }
 if(typeof renderers==='object'){
  const previousHome=renderers.home;
  renderers.home=async function(root){
   // Keep the Personal Intelligence Center overview contract on Domov.
   // Workspace summary is additive and must not replace health, capacity, or PIC copy.
   if(typeof previousHome==='function')await previousHome(root);
   const panel=el('section',undefined,'ows-home');
   root.append(panel);
   try{await renderWorkspaceHome(panel);}
   catch(_e){panel.append(el('p','Workspace summary unavailable.','ows-stale'));}
  };
  renderers.overview=renderers.home;
  renderers.dashboard=renderers.home;
  renderers.resolutions=resolutionsPage;
  renderers.problems=problemsPage;
  renderers.jira=jiraKnowledgePage;
  renderers.timeline=timelinePage;
 }
 if(typeof PIC_MORE_LINKS!=='undefined'&&Array.isArray(PIC_MORE_LINKS)){
  for(const item of [['resolutions','Resolutions'],['problems','Problems'],['jira','Jira Knowledge'],['timeline','Timeline']]){
   if(!PIC_MORE_LINKS.some(row=>row[0]===item[0]))PIC_MORE_LINKS.push(item);
  }
 }
 const originalSave=typeof savePrefs==='function'?savePrefs:null;
 if(originalSave){
  savePrefs=function(){
   originalSave();
   persistWorkspacePreferences();
  };
 }
 const boot=async function(){
  await migrateLocalPreferences();
  connectWorkspaceEvents();
 };
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();
 window.workspaceContext=workspaceContext;
})();
