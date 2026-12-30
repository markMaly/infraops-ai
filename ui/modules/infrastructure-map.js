/* Infrastructure dependency map. */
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
 const candidates=card('Navrhované závislosti','Kandidát nie je potvrdený fakt. Potvrdenie vyžaduje operátora.');
 const history=card('História a obnova','Poradie obnovy a slepé miesta len z uloženého grafu.');
 root.append(stage,detail,sim,candidates,history);
 let graph={nodes:[],edges:[]};
 try{graph=await request('/dependency-intelligence');}
 catch(_e){
  stage.replaceChildren(el('p','Mapa závislostí je nedostupná. Žiadny stav sa nedomýšľa.','ds-error'));
  return;
 }
 const nodes=Array.isArray(graph.nodes)?graph.nodes.map(n=>typeof n==='string'?{id:n,label:n,node_type:'HOST',site:'legacy'}:n):[];
 const edges=Array.isArray(graph.edges)?graph.edges:[];
 const sites=[...new Set(nodes.map(n=>n.site).filter(Boolean))].sort();
 for(const s of sites)site.append(new Option(s,s));
 const kinds=[...new Set(nodes.map(n=>n.node_type).filter(Boolean))].sort();
 for(const k of kinds)kind.append(new Option(k,k));
 let selected=null,selectedMany=[],scale=1,ox=0,oy=0,drag=null;
 function visible(){
  const term=search.value.trim().toLowerCase();
  return nodes.filter(n=>(!site.value||n.site===site.value)&&(!kind.value||n.node_type===kind.value)&&(!criticality.value||n.criticality===criticality.value)&&(!term||String(n.label||n.id).toLowerCase().includes(term)));
 }
 function draw(){
  stage.replaceChildren();
  const vis=visible();
  if(!nodes.length){
   stage.append(el('p','Graf závislostí je prázdny. Žiadne zariadenie nie je uložené.','ds-empty'));
   return;
  }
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
   const failed=n.health==='FAILED'||n.health==='UNREACHABLE'||n.status==='failed';
   const degraded=n.health==='DEGRADED';
   const healthy=n.health==='HEALTHY';
   c.setAttribute('fill',failed?'#f07178':degraded?'#e6a23c':healthy?'#3ecf8e':'#8b98a8');
   c.setAttribute('aria-label',(n.label||n.id)+' '+(failed?'potvrdená porucha':healthy?'zdravé':degraded?'degradované':'neznáme'));
   c.style.cursor='pointer';
   c.addEventListener('click',ev=>{
    if(ev.shiftKey){if(!selectedMany.includes(n.id))selectedMany.push(n.id);}
    else selectedMany=[n.id];
    selected=n.id;show(n);draw();
   });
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
  detail.append(el('p','Vybrané naraz: '+(selectedMany.join(', ')||'žiadne')+'. Shift vyberie viac zariadení.'));
  const actions=el('div',undefined,'adaptive-feedback');
  actions.append(button('Simulovať výpadok',async()=>{
   const result=await request('/dependency-intelligence/what-if',{targets:selectedMany.length?selectedMany:[n.id]});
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
 for(const candidate of graph.candidates||[]){
  candidates.append(el('p',candidate.proposal_sk||'Kandidát bez vysvetlenia.'));
  candidates.append(button('Potvrdiť',async()=>{await request('/dependency-intelligence/candidate',{candidate_id:candidate.id,action:'confirm'});navigate('topology');}));
  candidates.append(button('Zamietnuť',async()=>{await request('/dependency-intelligence/candidate',{candidate_id:candidate.id,action:'reject'});navigate('topology');}));
 }
 history.append(el('p',graph.history_sk||'História nie je dostupná.'));
 history.append(el('p','Poradie obnovy: '+((graph.recovery_order||[]).join(', ')||'žiadne zlyhané uzly')));
 history.append(el('p','Spoločná príčina: '+(((graph.shared_failure||{}).shared_upstreams||[]).join(', ')||'neurčená')));
 history.append(el('p','Slepé miesta: '+((graph.blind_spots||[]).slice(0,12).join(', ')||'žiadne')));
 const snaps=((graph.history||{}).snapshots||[]);
 history.append(el('p','Snímky: '+snaps.length+' · zmeny: '+(((graph.history||{}).changes||[]).length)));
 if(snaps.length>=2){
  const first=snaps[0].payload||{}, last=snaps[snaps.length-1].payload||{};
  history.append(el('p','Porovnanie: uzly '+ (first.nodes??'?')+' → '+(last.nodes??'?')+', vzťahy '+(first.edges??'?')+' → '+(last.edges??'?')));
 }else history.append(el('p','Historické porovnanie potrebuje aspoň dve uložené snímky. Chýbajúci dôkaz ostáva neznámy.'));
 history.append(el('p','Vybrané naraz: '+(selectedMany.join(', ')||'žiadne')+'. Shift vyberie viac zariadení.'));
 history.append(el('a','Incidenty','#'));
 history.lastChild.href='#incidents';
 draw();
}
