/* Integration and credential management. Stored secrets are never rendered. */
(function(){
 async function loadJson(path){return request(path);}
 function secretNote(){return el('p','Stored passwords, tokens, keys and passphrases are never displayed.','muted im-secret-note');}
 async function renderCatalog(root){
  const data=await loadJson('/operations-workspace/integrations/catalog');
  const card=el('section',undefined,'im-card');
  card.append(el('h3','Integration catalog'));
  for(const item of data.integrations||[]){
   const row=el('div',undefined,'im-row');
   row.append(el('strong',item.display_name),el('span',item.supported?'Adapter available':'No working adapter','muted'));
   card.append(row);
  }
  root.append(card);
 }
 async function renderIntegrations(root){
  const layout=root.classList&&root.classList.contains('im-layout')?root:el('div',undefined,'im-layout');
  if(layout!==root)root.append(layout);
  layout.append(el('h2','Integration management'),el('p','Search the catalog, review connection health, and keep recovery permissions separate from monitoring.','muted'));
  const search=el('input');search.type='search';search.placeholder='Search integrations';search.setAttribute('aria-label','Search integrations');
  layout.append(search);
  try{
   await renderCatalog(layout);
   const data=await loadJson('/operations-workspace/integrations');
   const list=el('section',undefined,'im-card');
   list.append(el('h3','Configured integrations'),secretNote());
   for(const item of data.integrations||[]){
    const row=el('div',undefined,'im-card');
    row.append(el('strong',item.display_name||item.id),el('p',(item.integration_type||'')+' · '+(item.connection_state||'UNKNOWN')+' · '+(item.endpoint||'no endpoint')));
    row.append(el('p',(item.health&&item.health.explanation)||'','muted'));
    row.append(button('Test connection',async()=>{const result=await request('/operations-workspace/integrations/test',{id:item.id});toast(result.state+': '+(result.explanation||''));}));
    list.append(row);
   }
   if(!(data.integrations||[]).length)list.append(el('p','No managed integrations yet. Incomplete configurations can be saved as disabled drafts.','muted'));
   layout.append(list);
   layout.append(button('Start onboarding',()=>startOnboarding(layout).catch(err=>toast(err.message)),'primary'));
  }catch(err){
   layout.append(el('p','Integration management unavailable: '+err.message,'muted'));
  }
 }
 async function startOnboarding(root){
  const started=await request('/operations-workspace/integrations/onboarding',{action:'start',integration_type:'jira'});
  const card=el('section',undefined,'im-card');
  card.append(el('h3','Guided onboarding'),el('p','Step '+started.step+' of 9. Recovery permissions are not granted automatically.'));
  const endpoint=el('input');
  endpoint.placeholder='https://jira.example';
  endpoint.setAttribute('aria-label','Jira endpoint');
  const profile=el('input');
  profile.placeholder='Credential profile';
  profile.setAttribute('aria-label','Credential profile');
  card.append(endpoint,profile,button('Save Jira draft',async()=>{
   if(!endpoint.value)return toast('Enter the enrolled Jira endpoint.');
   await request('/operations-workspace/integrations/onboarding',{step:3,id:'jira-draft',integration_type:'jira',display_name:'Jira',endpoint:endpoint.value,credential_profile:profile.value||null,monitoring_enabled:true});
   toast('Draft saved disabled until validation succeeds.');
  }));
  root.append(card);
 }
 async function renderCredentials(root){
  head(root,'Credentials','Settings → Credentials → NordPass. References and metadata only. Secrets are never displayed.');
  root.append(secretNote());
  try{
   const nordpass=await loadJson('/operations-workspace/credentials/nordpass');
   const box=el('section',undefined,'im-card');
   box.append(el('h3','NordPass'));
   box.append(el('p','Provider: '+(nordpass.provider||'nordpass')+' · mode: '+(nordpass.runtime_mode||'NORDPASS_PROVISIONED')));
   box.append(el('p','CLI: '+(nordpass.cli_available?'available':'unavailable')+' · authentication: '+(nordpass.authenticated?'signed in':'not signed in')+' · vault: '+(nordpass.vault_locked===true?'locked':nordpass.vault_locked===false?'unlocked':'unknown')));
   box.append(el('p','Enrolled credentials: '+String(nordpass.enrolled_credentials||0)+' · active bindings: '+String(nordpass.active_bindings||0)));
   box.append(el('p','Last synchronization: '+(nordpass.last_sync||'never')+' · last validation: '+(nordpass.last_validation||'never')+' · unattended direct mode: unsupported'));
   box.append(el('p','Provisioned locally: '+String(nordpass.credentials_provisioned||0)+' · unavailable locally: '+String(nordpass.credentials_unavailable||0)+' · managed profiles: '+String(nordpass.managed_profiles||nordpass.enrolled_credentials||0)+' · expiring: '+String((nordpass.expiring_credentials||[]).length)));
   box.append(el('p','Circuit: '+(nordpass.circuit_breaker_state||'CLOSED')+' · requests last minute: '+String(nordpass.requests_last_minute||0)+' · local reads: '+String(nordpass.local_reads_total||0)+' · coalesced: '+String(nordpass.requests_coalesced_total||0)+' · next retry: '+(nordpass.next_retry_at||'none')));
   box.append(el('p','Pending rotations: '+((nordpass.pending_rotations||[]).join(', ')||'none')+' · synchronization delayed: '+(nordpass.synchronization_delayed?'yes':'no')+'. Automatic change detection is unavailable from the provider.','muted'));
   box.append(el('p','Verification source: '+(nordpass.status_source||'unverified')+'. Application request limits are internal defaults, not official NordPass limits.','muted'));
   if(nordpass.operator_action_required)box.append(el('p','NordPass needs an attended sign-in or vault unlock outside JARVIS. JARVIS never asks for the Master Password.','ows-stale'));
   box.append(el('p','Affected integrations: '+((nordpass.affected_integrations||[]).join(', ')||'none'),'muted'));
   box.append(el('p','Dependent services: '+((nordpass.dependent_services||[]).join(', ')||'none'),'muted'));
   box.append(el('p','Synchronization history: '+((nordpass.synchronization_history||[]).map(item=>item.action).join(', ')||'none'),'muted'));
   box.append(button('Test provider',()=>request('/operations-workspace/credentials/nordpass/validate',{}).then(()=>navigate('settings')).catch(err=>toast(err.message))));
   box.append(button('Refresh metadata',()=>request('/operations-workspace/credentials/nordpass/refresh',{}).then(()=>navigate('settings')).catch(err=>toast(err.message))));
   box.append(button('Synchronize authorized profiles',()=>request('/operations-workspace/credentials/nordpass/provision-selected',{ids:nordpass.managed_profile_ids||[]}).then(()=>navigate('settings')).catch(err=>toast(err.message))));
   box.append(button('Synchronize selected profiles',()=>request('/operations-workspace/credentials/nordpass/provision-selected',{ids:nordpass.profiles_needing_provision||[]}).then(()=>navigate('settings')).catch(err=>toast(err.message))));
   box.append(button('Validate local credentials',()=>request('/operations-workspace/credentials/failures').then(data=>toast('Correlated credential groups: '+String((data.groups||[]).length))).catch(err=>toast(err.message))));
   box.append(button('Review pending rotations',()=>toast('Pending rotations: '+((nordpass.pending_rotations||[]).join(', ')||'none'))));
   box.append(button('Show dependent services',()=>toast('Dependent services: '+((nordpass.dependent_services||[]).join(', ')||'none'))));
   root.append(box);
  }catch(err){
   root.append(el('p','NordPass status unavailable: '+err.message,'muted'));
  }
  const data=await loadJson('/operations-workspace/credentials');
  root.append(el('p','Entry mode: '+(data.entry_mode||'LOCAL_SECURE')+' · browser secret entry: disabled for NordPass references'));
  for(const profile of data.profiles||[]){
   const card=el('section',undefined,'im-card');
   card.append(el('strong',profile.display_name||profile.id),el('p',(profile.credential_type||'')+' · '+(profile.secret_provider||'')+' · v'+(profile.version||1)));
   card.append(el('p','Used by: '+((profile.referencing_services||[]).join(', ')||'none'),'muted'));
   const integration=el('input');
   integration.placeholder='Integration id';
   integration.setAttribute('aria-label','Integration id for '+profile.id);
   card.append(integration,button('Assign credential',async()=>{
    try{
     const result=await request('/operations-workspace/credentials/nordpass/bind',{profile_id:profile.id,integration_id:integration.value});
     toast(result.bound?'Credential assigned.':'Credential assignment was not recorded.');
    }catch(err){toast(err.message);}
   }));
   card.append(button('Review rotation impact',async()=>{
    try{
     const result=await request('/operations-workspace/credentials/rotate',{action:'impact',id:profile.id});
     toast('Rotation impact: '+String((result.referencing_integrations||[]).length)+' integrations. Browser secret entry stays disabled.');
    }catch(err){toast(err.message);}
   }));
   root.append(card);
  }
  const rec=await loadJson('/operations-workspace/credentials/recommendations');
  const box=el('section',undefined,'im-card');
  box.append(el('h3','Recommendations'));
  for(const item of rec.recommendations||[])box.append(el('p',item.explanation||item.kind));
  if(!(rec.recommendations||[]).length)box.append(el('p','No credential recommendations from current evidence.','muted'));
  root.append(box);
 }
 async function renderDiagnostics(root){
  head(root,'Connection diagnostics','Authentication failures are not treated as infrastructure outages.');
  const data=await loadJson('/operations-workspace/integrations');
  for(const item of data.integrations||[]){
   const card=el('section',undefined,'im-card');
   card.append(el('strong',item.display_name||item.id),el('p',(item.health&&item.health.explanation)||item.connection_state));
   root.append(card);
  }
 }
 async function renderAudit(root){
  head(root,'Audit history','Credential and integration changes. Secret values are redacted.');
  const data=await loadJson('/operations-workspace/credentials/audit');
  for(const row of data.audit||[]){
   root.append(el('p',(row.action||'')+' · '+(row.subject||'')+' · '+(row.actor||'')));
  }
 }
 function settingsPage(kind){
  return async function(root){
   if(kind==='credentials')return renderCredentials(root);
   if(kind==='diagnostics')return renderDiagnostics(root);
   if(kind==='audit')return renderAudit(root);
   if(kind==='access'){head(root,'Access control','Credential assignment is authorized on the server. Browser role claims are ignored.');return;}
   if(kind==='environments'){head(root,'Environments','Integrations and credentials are scoped by environment and site.');return;}
   if(kind==='infrastructure'){head(root,'Infrastructure','Managed integrations reference enrolled infrastructure. Missing adapters stay unavailable.');return;}
   return renderIntegrations(root);
  };
 }
 if(typeof PAGES==='object'){
  PAGES.credentials='Credentials';
  PAGES.diagnostics='Connection diagnostics';
 }
 if(typeof renderers==='object'){
  const previousIntegrations=renderers.integrations;
  renderers.integrations=async function(root){
   // Preserve the existing connection wizard contract, then add catalog management.
   if(typeof previousIntegrations==='function')await previousIntegrations(root);
   const panel=el('section',undefined,'im-layout');
   root.append(panel);
   try{await renderIntegrations(panel);}
   catch(err){panel.append(el('p','Integration management unavailable: '+err.message,'muted'));}
  };
  renderers.credentials=settingsPage('credentials');
 }
 if(typeof SETTINGS_SECTIONS!=='undefined'&&Array.isArray(SETTINGS_SECTIONS)){
  const extra=[
   {id:'credentials',title:'Credentials'},
   {id:'infrastructure',title:'Infrastructure'},
   {id:'environments',title:'Environments'},
   {id:'access',title:'Access control'},
   {id:'diagnostics',title:'Connection diagnostics'},
   {id:'audit',title:'Audit history'}
  ];
  for(const item of extra){if(!SETTINGS_SECTIONS.some(row=>row.id===item.id))SETTINGS_SECTIONS.push(item);}
 }
 if(typeof resolverSettingsPage==='function'){
  const original=resolverSettingsPage;
  resolverSettingsPage=async function(root){
   await original(root);
   const nav=root.querySelector('.settings-nav');
   if(!nav)return;
   const body=root.querySelector('.settings-body');
   for(const item of [{id:'credentials',title:'Credentials'},{id:'infrastructure',title:'Infrastructure'},{id:'environments',title:'Environments'},{id:'access',title:'Access control'},{id:'diagnostics',title:'Connection diagnostics'},{id:'audit',title:'Audit history'}]){
    const existing=nav.querySelector('[data-id="'+item.id+'"]');
    if(existing){
     existing.addEventListener('click',()=>{
      if(!body)return;
      body.replaceChildren();
      const pane=el('div');body.append(pane);settingsPage(item.id)(pane);
     });
     continue;
    }
    const b=button(item.title,()=>{
     for(const other of nav.querySelectorAll('button'))other.setAttribute('aria-current',String(other.dataset.id===item.id));
     if(body){body.replaceChildren();const pane=el('div');body.append(pane);settingsPage(item.id)(pane);}
    },'ds-btn');
    b.dataset.id=item.id;nav.append(b);
   }
  };
  if(typeof renderers==='object')renderers.settings=resolverSettingsPage;
 }
})();
