import {catalog,defaultLayout,types,parsers,contexts,getAction,normalize,parseResult,formatResult,displayValue,interpolate,validateDefinition,moveItem,cleanProfile} from './action-engine.js';
const $=s=>document.querySelector(s);
const el=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n};
const button=(text,fn,cls='secondary')=>{const b=el('button',cls,text);b.type='button';b.onclick=fn;return b};
const options=(values,selected)=>{const n=el('select');for(const item of values){const pair=Array.isArray(item)?item:[item,item];n.add(new Option(pair[1],pair[0]))}n.value=selected??n.options[0]?.value;return n};
const wait=ms=>new Promise(r=>setTimeout(r,ms));
const reduceMotion=()=>matchMedia('(prefers-reduced-motion: reduce)').matches;
export function createDashboard({request,invoke,toast,isBusy}){
  const grid=$('#action-grid'),addable=$('#action-addable'),editor=$('#action-editor'),editorBody=$('#action-editor-body'),editButton=$('#edit-actions');
  let profile=cleanProfile(null),loaded=false,saveTail=Promise.resolve(),hostId='',hostName='',online=false,active=false,editing=false,live=false,drag=null,editEpoch=0;
  let currentLayout=[],views=new Map(),state=new Map(),running=new Set(),timer=0;
  const key=(host,id)=>host+':'+id;
  const getState=(host,id)=>{const k=key(host,id);if(!state.has(k))state.set(k,{values:{},history:[],status:'idle',lastRead:0});return state.get(k)};
  function load(){
    return invoke('loadActions').then(data=>{profile=cleanProfile(data);loaded=true;switchLayout();render()}).catch(e=>{loaded=false;toast('Dashboard storage unavailable: '+e.message,true)});
  }
  function save(){
    if(!loaded)return;
    const snapshot=JSON.stringify(profile);
    saveTail=saveTail.catch(()=>{}).then(()=>invoke('saveActions',snapshot)).catch(e=>toast('Dashboard was not saved: '+e.message,true));
  }
  function switchLayout(){
    currentLayout=hostId?(profile.layouts[hostId]??[...defaultLayout]):[];
    currentLayout=[...currentLayout];
  }
  function storeLayout(){if(!hostId||!loaded)return;profile.layouts[hostId]=[...currentLayout];save()}
  function host(id,name,connected){
    if(id!==hostId){endDrag(false);editing=false;editEpoch++;editor.close();hostId=id;hostName=name;online=connected;live=false;switchLayout();render()}
    else{hostName=name;online=connected;sync()}
  }
  function page(value){
    active=value;if(!active){endDrag(false);if(editing)toggleEdit(false);editor.close()}schedule()
  }
  function sync(){
    editButton.disabled=!hostId||!loaded;
    for(const v of views.values())updateView(v);
    schedule()
  }
  function toggleEdit(force){
    if(!hostId||!loaded)return;
    const next=typeof force==='boolean'?force:!editing;if(next===editing)return;
    endDrag(false);editing=next;editEpoch++;if(editing)live=false;else storeLayout();
    render()
  }
  editButton.onclick=()=>toggleEdit();
  function animatePositions(before){
    if(reduceMotion())return;
    for(const child of grid.children){
      const old=before.get(child.dataset.actionId),r=child.getBoundingClientRect();
      if(old&&child!==drag?.source&&(old.x!==r.x||old.y!==r.y)){
        child.getAnimations().forEach(a=>a.cancel());
        child.animate([{transform:'translate('+(old.x-r.x)+'px,'+(old.y-r.y)+'px)'},{transform:'none'}],{duration:240,easing:'cubic-bezier(.2,.75,.25,1)'});
      }
    }
  }
  const positions=()=>new Map([...grid.children].map(n=>[n.dataset.actionId,n.getBoundingClientRect()]));
  function reorder(id,target){
    const from=currentLayout.indexOf(id),to=currentLayout.indexOf(target);if(from<0||to<0||from===to)return;
    const before=positions();currentLayout=moveItem(currentLayout,from,to);
    for(const actionId of currentLayout){const v=views.get(actionId);if(v)grid.append(v.card)}
    animatePositions(before);
  }
  function remove(id){
    if(!editing)return;
    const v=views.get(id);currentLayout=currentLayout.filter(x=>x!==id);
    const before=positions();
    if(v){v.card.remove();views.delete(id)}
    animatePositions(before);renderCatalog();storeLayout();
    $('#action-empty').hidden=currentLayout.length>0||editing;
  }
  function add(id){
    if(!editing||currentLayout.includes(id)||!getAction(id,profile.custom))return;
    currentLayout.push(id);const v=buildCard(getAction(id,profile.custom));views.set(id,v);grid.append(v.card);
    if(!reduceMotion())v.card.animate([{opacity:0,transform:'scale(.93)'},{opacity:1,transform:'none'}],{duration:230,easing:'ease-out'});
    renderCatalog();storeLayout();v.card.scrollIntoView({block:'nearest',behavior:reduceMotion()?'instant':'smooth'});
  }
  function render(){
    if(!grid)return;
    grid.replaceChildren();views.clear();grid.classList.toggle('editing',editing);
    editButton.textContent=editing?'Done':'Edit';editButton.setAttribute('aria-label',editing?'Done editing':'Edit dashboard');
    $('#actions-title').textContent=editing?'Edit dashboard':'Actions';
    for(const id of currentLayout){const d=getAction(id,profile.custom);if(!d)continue;const v=buildCard(d);views.set(id,v);grid.append(v.card)}
    $('#action-empty').hidden=currentLayout.length>0||editing;renderCatalog();sync();
  }
  function renderCatalog(){
    addable.hidden=!hostId||!loaded;
    addable.replaceChildren();
    if(!hostId||!loaded)return;
    if(!editing){
      const row=el('div','line');const label=el('div');label.append(el('strong','','Live read-only widgets'),el('p','tiny muted','Refresh supported statistics while this page is visible.'));
      const toggle=button(live?'Live on':'Live off',()=>{live=!live;renderCatalog();schedule()});row.append(label,toggle);addable.append(row);return;
    }
    addable.append(el('h2','','Addable widgets'),el('p','muted tiny','Hold a card or drag its handle to move it. Controls are disabled in edit mode.'));
    addable.append(button('+ Create custom action',()=>openEditor(null),'primary'));
    const search=el('input');search.placeholder='Search actions';search.type='search';search.setAttribute('aria-label','Search actions');addable.append(search);
    const list=el('div');addable.append(list);
    const populate=()=>{
      list.replaceChildren();const query=search.value.toLowerCase().trim();
      for(const d of [...catalog,...profile.custom].filter(x=>!currentLayout.includes(x.id)&&(!query||(x.title+' '+(x.description||'')+' '+x.platform).toLowerCase().includes(query)))){
        const row=el('div','action-add-row');const plus=button('+',()=>add(d.id),'quiet plus');plus.setAttribute('aria-label','Add '+d.title);
        const icon=el('span','widget-icon',d.icon||'◇'),info=el('span');info.append(el('strong','',d.title),el('small','',(d.platform==='linux'?'Linux':'Windows')+' · '+d.type+(d.description?' · '+d.description:'')));
        row.append(plus,icon,info);
        info.addEventListener('click',()=>add(d.id));
        if(d.id.startsWith('custom-'))row.append(button('Edit',()=>openEditor(d),'quiet'));
        list.append(row);
      }
    };search.oninput=populate;populate();
  }
  function fieldInput(spec,value,change){
    let n;
    if(spec.type==='select')n=options((spec.options||[]).map(x=>[x,x]),value);
    else if(spec.type==='toggle'){n=el('input');n.type='checkbox';n.checked=value===true;n.onchange=()=>change(n.checked);return n}
    else{
      n=el('input');n.type=spec.type==='slider'?'range':spec.type==='number'?'number':'text';
      if(spec.type==='slider'||spec.type==='number'){
        if(Number.isFinite(spec.min))n.min=String(spec.min);if(Number.isFinite(spec.max))n.max=String(spec.max);n.step=String(spec.step||1);
      }
      n.placeholder=spec.placeholder||'Enter value';n.value=value??(spec.type==='slider'?spec.min??0:'');n.spellcheck=false;
    }
    n.oninput=()=>change(n.value);return n;
  }
  function buildCard(d,temporary=false){
    const h=hostId,st=temporary?{values:{},history:[],status:'idle',lastRead:0}:getState(h,d.id);
    const card=el('article','card action-widget'+(d.width===2?' wide':''));card.dataset.actionId=d.id;
    const top=el('div','widget-top');top.append(el('span','widget-icon',d.icon||'◇'),el('h2','',d.title));card.append(top);
    const value=el('div','widget-value','—'),status=el('div','widget-state','Not read yet'),controls=el('div','widget-controls'),details=el('details','widget-details'),raw=el('pre','widget-raw');details.append(el('summary','','Details'),raw);
    let path=null,control=null,readButton=null,runButton=null;
    const v={d,h,card,st,value,status,controls,details,raw,temporary,inputs:[],path,control,readButton,runButton};
    if(d.type==='graph'){
      const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 180 54');svg.setAttribute('preserveAspectRatio','none');svg.classList.add('widget-graph');path=document.createElementNS(svg.namespaceURI,'path');svg.append(path);v.path=path;
      card.append(value,svg);
    }else card.append(value);
    if(d.type==='toggle'){
      const label=el('label','widget-toggle');label.append(el('span','','Enabled'));
      control=fieldInput(d,st.values.value,b=>{const previous=st.parsed?.value;control.checked=previous===true;execute(v,'run',{value:b})});
      label.append(control);controls.append(label);v.control=control;v.inputs.push(control);
    }else if(d.type==='slider'||d.type==='number'||d.type==='text'||d.type==='select'){
      const defaultValue=d.type==='slider'?(d.min??0):d.type==='select'?(d.options?.[0]??''):'';
      if(st.values.value===undefined)st.values.value=defaultValue;
      control=fieldInput(d,st.values.value,x=>{st.values.value=x;if(d.type==='slider')v.inputLabel.textContent=x});
      if(d.type==='slider'){v.inputLabel=el('label','',String(st.values.value));controls.append(v.inputLabel)}
      v.control=control;v.inputs.push(control);controls.append(control);
    }else if(d.type==='form'){
      for(const f of d.fields||[]){
        if(st.values[f.id]===undefined)st.values[f.id]=f.type==='toggle'?false:'';
        const label=el('label','',f.label||f.id),n=fieldInput(f,st.values[f.id],x=>st.values[f.id]=x);label.append(n);v.inputs.push(n);controls.append(label);
      }
    }
    if(!['monitor','graph','toggle'].includes(d.type)){
      runButton=button(d.type==='slider'?'Apply':d.type==='button'?'Run':'Submit',()=>execute(v,'run',{...st.values}),'primary');v.runButton=runButton;controls.append(runButton)
    }
    if(d.read||d.nativeRead){
      readButton=button('Refresh',()=>execute(v,'read',{}),'secondary');v.readButton=readButton;controls.append(readButton)
    }
    if(editing&&!temporary){
      const bar=el('div','widget-editbar');
      const removeBtn=button('−',()=>remove(d.id),'remove-widget');removeBtn.setAttribute('aria-label','Remove '+d.title);
      const grip=el('span','widget-grip','⠿');grip.setAttribute('aria-label','Drag to reorder');
      const left=button('↑',()=>{const i=currentLayout.indexOf(d.id);if(i>0){reorder(d.id,currentLayout[i-1]);storeLayout()}},'quiet');
      const right=button('↓',()=>{const i=currentLayout.indexOf(d.id);if(i<currentLayout.length-1){reorder(d.id,currentLayout[i+1]);storeLayout()}},'quiet');
      bar.append(removeBtn,grip,left,right);
      if(d.id.startsWith('custom-'))bar.append(button('Edit',()=>openEditor(d),'quiet'));
      card.append(bar);
    }
    card.append(controls,status,details);updateView(v);return v;
  }
  function updateView(v){
    const {d,st,value,status,details,raw,control}=v;
    const disabled=!online||v.h!==hostId||editing&&!v.temporary||running.has(key(v.h,d.id))||isBusy();
    for(const input of v.inputs)input.disabled=disabled||(d.type==='toggle'&&!!(d.read||d.nativeRead)&&typeof st.parsed?.value!=='boolean');
    if(v.runButton)v.runButton.disabled=disabled;
    if(v.readButton)v.readButton.disabled=disabled;
    if(d.type==='toggle'&&control&&typeof st.parsed?.value==='boolean')control.checked=st.parsed.value;
    const result=st.result;
    const formatted=st.formatted||'—';value.textContent=formatted;
    value.classList.toggle('compact',formatted.length>22||formatted.includes('\n'));
    status.dataset.state=st.status;
    status.textContent=st.status==='idle'?(d.read||d.nativeRead?'Tap Refresh':'Ready'):st.status==='pending'?'Waiting for command…':st.status==='success'?'Completed'+(result?' · '+Math.round(result.duration_ms)+' ms':'')+(result?.truncated?' · truncated':''):st.message||st.status;
    if(result){raw.textContent=JSON.stringify({stdout:result.stdout,stderr:result.stderr,exit_code:result.exit_code,duration_ms:result.duration_ms,truncated:result.truncated,state:result.state,message:result.message},null,2);details.hidden=false}else details.hidden=true;
    if(v.path){
      const values=st.history;if(values.length){
        const min=Number.isFinite(d.min)?d.min:Math.min(...values),max=Number.isFinite(d.max)?d.max:Math.max(...values);
        const p=values.map((n,i)=>(i?'L':'M')+(i*180/Math.max(1,values.length-1)).toFixed(1)+' '+(52-50*Math.max(0,Math.min(1,(n-min)/Math.max(.001,max-min)))).toFixed(1)).join(' ');
        v.path.setAttribute('d',p);
      }else v.path.removeAttribute('d');
    }
  }
  function refreshView(v){if(v.temporary)updateView(v);const visible=views.get(v.d.id);if(visible&&visible.h===v.h&&visible.st===v.st)updateView(visible)}
  function makeInvocation(d,kind,values){
    if((kind==='read'&&d.nativeRead)||(kind==='run'&&d.native)){
      const action=kind==='read'?d.nativeRead:d.native,args={action};
      if(action==='volume'){const n=Number(values.value);if(!Number.isInteger(n)||n<0||n>100)throw Error('Volume must be 0–100');args.volume=n}
      if(action==='mute'){if(typeof values.value!=='boolean')throw Error('Invalid mute state');args.muted=values.value}
      if(action==='message'){if(!String(values.value||'').trim())throw Error('Enter a message');args.message=String(values.value)}
      return {tool:'quick_action',resultTool:'user_command_result',args};
    }
    const tool=contexts[d.context];if(!tool)throw Error('Invalid command context');
    const template=kind==='read'?d.read:d.type==='toggle'?(values.value?d.on:d.off):d.command;
    if(!template)throw Error('No command configured');
    let command=interpolate(template,d,values);
    if(!d.id.startsWith('custom-')&&d.platform==='windows')command="$ErrorActionPreference='Stop'; "+command;
    return {tool,resultTool:tool+'_result',args:{command}};
  }
  async function execute(v,kind,values={},automatic=false){
    const {d,h,st}=v,k=key(h,d.id);
    if(!h||h!==hostId||!online||running.has(k)||isBusy()||editing&&!v.temporary)return;
    if(running.size>=2){if(!automatic)toast('Two actions are already running');return}
    if(kind==='run'&&(d.confirm||v.temporary)&&!confirm('Run '+d.title+' on '+hostName+'?\nContext: '+d.context.replaceAll('_',' ')))return;
    if(kind==='read'&&v.temporary&&!confirm('Test the refresh command on '+hostName+'?'))return;
    let inv;
    try{inv=makeInvocation(d,kind,values)}catch(e){st.status='error';st.message=e.message;refreshView(v);return}
    running.add(k);st.status='pending';st.message='';st.lastRead=Date.now();refreshView(v);
    const start=performance.now();let result;
    try{
      let raw=await request(inv.tool,{...inv.args,host_id:h});result=normalize(raw,performance.now()-start);
      if(result.runId&&result.state==='pending'){
        const id=result.runId;
        for(let i=0;i<75;i++){
          await wait(850);
          raw=await request(inv.resultTool,{host_id:h,run_id:id});result=normalize(raw,performance.now()-start);
          if(result.state!=='pending')break;
        }
      }
      st.result=result;st.status=result.state;
      const parsed=parseResult(result,d.parser,d.path);st.parsed=parsed;
      if(result.state==='success'&&!parsed.issue){
        st.formatted=formatResult(d.format,result,parsed)||'Done';
        if(d.type==='toggle'&&typeof parsed.value==='boolean')st.values.value=parsed.value;
        if(d.type==='slider'&&typeof parsed.value==='number'){
          st.values.value=Math.max(d.min,Math.min(d.max,parsed.value));const visible=views.get(d.id);
          for(const view of [v,visible])if(view?.h===h&&view.control){view.control.value=st.values.value;if(view.inputLabel)view.inputLabel.textContent=String(st.values.value)}
        }
        if(typeof parsed.value==='number'){st.history.push(parsed.value);if(st.history.length>40)st.history.shift()}
      }else{
        st.status=parsed.issue?'error':result.state;
        st.message=parsed.issue||(result.state==='pending'?'Still pending; no automatic retry':result.state==='denied'?'Permission denied or execution not approved':result.state==='timeout'?'Command timed out':result.state==='unknown'?'Execution outcome not confirmed':result.stderr.trim().slice(0,240)||result.message||'Exit code '+result.exit_code);
        if(!st.formatted)st.formatted='—';
      }
    }catch(e){st.status='error';st.message=e.message||'Request failed'}
    finally{running.delete(k);if(automatic&&st.status!=='success'){live=false;renderCatalog();toast('Live refresh paused: '+(st.message||st.status),true)}refreshView(v);schedule()}
  }
  function schedule(){
    clearTimeout(timer);if(!active||document.hidden||!live||editing||!online)return;
    timer=setTimeout(()=>{
      if(!active||document.hidden||!live||editing||!online)return;
      if(!running.size&&!isBusy()){
        const candidates=[...views.values()].filter(v=>v.d.refresh&&v.d.read&&!v.d.id.startsWith('custom-')&&Date.now()-v.st.lastRead>=v.d.refresh*1000);
        if(candidates.length){execute(candidates[0],'read',{},true);return}
      }
      schedule()
    },1000);
  }
  document.addEventListener('visibilitychange',schedule);
  // FlClash editor interaction: hold then lift a card, reorder by hit-testing the
  // actual card boxes, cancel ordinary actions while editing, persist on release.
  function endDrag(commit=true){
    if(!drag)return;const p=drag;drag=null;clearTimeout(p.timer);
    if(p.clone){p.source.classList.remove('drag-source');p.clone.remove();if(commit)storeLayout();else{currentLayout=p.original;for(const id of currentLayout){const v=views.get(id);if(v)grid.append(v.card)}}}
    try{grid.releasePointerCapture(p.pointer)}catch{}
  }
  function activate(p){
    if(drag!==p||!editing)return;
    const r=p.source.getBoundingClientRect(),clone=p.source.cloneNode(true);
    clone.classList.add('widget-drag');clone.classList.remove('drag-source');clone.removeAttribute('data-action-id');
    clone.querySelectorAll('button,input,select,textarea').forEach(n=>n.tabIndex=-1);
    Object.assign(clone.style,{left:r.left+'px',top:r.top+'px',width:r.width+'px',height:r.height+'px'});
    clone.setAttribute('aria-hidden','true');document.body.append(clone);
    p.clone=clone;p.source.classList.add('drag-source');p.dx=p.x-r.left;p.dy=p.y-r.top;
    try{grid.setPointerCapture(p.pointer)}catch{}
  }
  grid.addEventListener('pointerdown',e=>{
    if(!editing||e.button!==0||e.target.closest('button'))return;
    const card=e.target.closest('.action-widget');if(!card)return;
    endDrag(false);const p={source:card,id:card.dataset.actionId,pointer:e.pointerId,x:e.clientX,y:e.clientY,original:[...currentLayout],clone:null};
    drag=p;p.timer=setTimeout(()=>activate(p),e.target.closest('.widget-grip')||e.pointerType==='mouse'?90:280);
  });
  grid.addEventListener('pointermove',e=>{
    const p=drag;if(!p||p.pointer!==e.pointerId)return;
    if(!p.clone){if(Math.hypot(e.clientX-p.x,e.clientY-p.y)>10)endDrag(false);return}
    e.preventDefault();p.clone.style.left=(e.clientX-p.dx)+'px';p.clone.style.top=(e.clientY-p.dy)+'px';
    const hit=document.elementFromPoint(e.clientX,e.clientY)?.closest('.action-widget');
    if(hit&&hit!==p.source&&grid.contains(hit))reorder(p.id,hit.dataset.actionId);
    if(e.clientY<75)window.scrollBy(0,-12);else if(e.clientY>innerHeight-100)window.scrollBy(0,12);
  },{passive:false});
  grid.addEventListener('pointerup',e=>{if(drag?.pointer===e.pointerId)endDrag(true)});
  grid.addEventListener('pointercancel',e=>{if(drag?.pointer===e.pointerId)endDrag(false)});
  grid.addEventListener('click',e=>{if(editing&&!e.target.closest('.widget-editbar')){e.preventDefault();e.stopImmediatePropagation()}},true);
  grid.addEventListener('contextmenu',e=>{if(editing)e.preventDefault()});
  function openEditor(existing){
    if(!editing||!loaded||!hostId)return;
    const editorHost=hostId,token=editEpoch;
    const model=existing?JSON.parse(JSON.stringify(existing)):{id:'custom-'+crypto.randomUUID(),title:'',icon:'◇',platform:'windows',type:'button',context:'user',parser:'text',format:'{{value}}',width:2,confirm:true,command:'',read:'',on:'',off:'',min:0,max:100,step:1,options:['Low','High'],fields:[{id:'value',label:'Value',type:'text'}]};
    editorBody.replaceChildren();const header=el('div','line');const title=el('h1','',existing?'Edit action':'Create action');title.style.fontSize='26px';header.append(title,button('Close',()=>editor.close(),'quiet'));editorBody.append(header);
    const error=el('p','error-text');error.setAttribute('role','alert');
    const field=(parent,label,node,help)=>{
      const group=el('div','field'),name=el('label','',label);name.append(node);group.append(name);if(help)group.append(el('small','',help));parent.append(group);return node;
    };
    const textInput=(value,update,max=80)=>{const n=el('input');n.value=value??'';n.maxLength=max;n.oninput=()=>update(n.value);return n};
    const area=(value,update,rows=3)=>{const n=el('textarea');n.value=value??'';n.rows=rows;n.spellcheck=false;n.oninput=()=>update(n.value);return n};
    field(editorBody,'Action name',textInput(model.title,x=>model.title=x));
    const kind=field(editorBody,'Control type',options(types.map(t=>[t,t[0].toUpperCase()+t.slice(1)]),model.type));
    const platform=field(editorBody,'Platform',options([['windows','Windows / PowerShell'],['linux','Linux / shell']],model.platform));platform.onchange=()=>model.platform=platform.value;
    const dynamic=el('div');editorBody.append(dynamic);
    function redraw(){
      dynamic.replaceChildren();const t=model.type;
      if(t==='monitor'||t==='graph'){
        field(dynamic,'Read / refresh command',area(model.read||'',x=>model.read=x), 'Run only when you tap Refresh. Custom actions do not auto-run.');
      }else if(t==='toggle'){
        field(dynamic,'Enable command',area(model.on||'',x=>model.on=x));
        field(dynamic,'Disable command',area(model.off||'',x=>model.off=x));
        field(dynamic,'Read current state (optional)',area(model.read||'',x=>model.read=x,2),'Return true or false. Set the parser to Boolean.');
      }else{
        field(dynamic,'Command template',area(model.command||'',x=>model.command=x),'Use {{value}} for one input, or {{fieldName}} for form fields. Text inputs are shell-quoted automatically; do not wrap the placeholder in quotes.');
        field(dynamic,'Read current state (optional)',area(model.read||'',x=>model.read=x,2));
      }
      if(['number','slider','graph'].includes(t)){
        const row=el('div','form-row');dynamic.append(row);
        for(const k of ['min','max','step']){const n=el('input');n.type='number';n.value=model[k]??(k==='max'?100:k==='step'?1:0);n.oninput=()=>model[k]=n.value===''?NaN:Number(n.value);field(row,k,n)}
      }
      if(t==='select')field(dynamic,'Options, one per line',area((model.options||[]).join('\n'),x=>model.options=x.split(/\r?\n/).map(v=>v.trim()).filter(Boolean)));
      if(t==='form')field(dynamic,'Fields: id | label | text/number/toggle',area((model.fields||[]).map(f=>f.id+' | '+f.label+' | '+f.type).join('\n'),x=>model.fields=x.split(/\r?\n/).filter(Boolean).map(l=>{const [id,label,type]=l.split('|').map(s=>s.trim());return {id,label,type}})),'Example: name | Service name | text');
    }
    kind.onchange=()=>{model.type=kind.value;if(model.type==='toggle')model.parser='boolean';if(['slider','number','graph'].includes(model.type))model.parser='number';parser.value=model.parser;redraw()};
    redraw();
    const advanced=el('details');advanced.append(el('summary','','Formatting & advanced settings'));editorBody.append(advanced);
    const context=field(advanced,'Execution context',options(Object.keys(contexts).map(k=>[k,k.replaceAll('_',' ')]),model.context));context.onchange=()=>model.context=context.value;
    const parser=field(advanced,'Result parser',options(parsers.map(k=>[k,k[0].toUpperCase()+k.slice(1)]),model.parser));parser.onchange=()=>model.parser=parser.value;
    field(advanced,'JSON field path (optional)',textInput(model.path||'',x=>model.path=x,120));
    field(advanced,'Display format',area(model.format||'{{value}}',x=>model.format=x,2),'Available: {{value}}, {{stdout}}, {{stderr}}, {{exit_code}}, {{duration_ms}}, {{json.field}}, {{state}}.');
    field(advanced,'Icon',textInput(model.icon||'◇',x=>model.icon=x,8));
    const width=field(advanced,'Widget size',options([['1','Half width'],['2','Full width']],String(model.width)));width.onchange=()=>model.width=Number(width.value);
    const check=el('label','field-check'),confirmInput=el('input');confirmInput.type='checkbox';confirmInput.checked=model.confirm!==false;confirmInput.onchange=()=>model.confirm=confirmInput.checked;check.append(confirmInput,el('span','','Confirm before running this command'));advanced.append(check);
    const preview=el('div');editorBody.append(error,preview);
    const row=el('div','button-row');
    const verified=()=>{const candidate=JSON.parse(JSON.stringify(model));validateDefinition(candidate);return candidate};
    row.append(button('Test action',()=>{try{if(editorHost!==hostId||token!==editEpoch)throw Error('Selected PC changed');const d=verified();preview.replaceChildren(el('h2','','Test on '+hostName),el('p','tiny muted','Use the controls below to run a real, owner-authorized command.'));const v=buildCard(d,true);preview.append(v.card);error.textContent=''}catch(e){error.textContent=e.message}},'secondary'));
    row.append(button('Save action',()=>{
      try{
        if(editorHost!==hostId||token!==editEpoch)throw Error('Selected PC changed');
        const d=verified(),index=profile.custom.findIndex(x=>x.id===d.id);
        if(index<0&&profile.custom.length>=80)throw Error('Custom action limit reached');
        if(index>=0)profile.custom[index]=d;else profile.custom.push(d);
        if(!currentLayout.includes(d.id))currentLayout.push(d.id);
        state.delete(key(hostId,d.id));storeLayout();editor.close();render();
      }catch(e){error.textContent=e.message}
    },'primary'));editorBody.append(row);
    if(existing)editorBody.append(button('Delete custom action',()=>{
      if(!confirm('Delete '+existing.title+' from every dashboard?'))return;
      profile.custom=profile.custom.filter(x=>x.id!==existing.id);
      for(const h of Object.keys(profile.layouts))profile.layouts[h]=profile.layouts[h].filter(x=>x!==existing.id);
      currentLayout=currentLayout.filter(x=>x!==existing.id);storeLayout();editor.close();render()
    },'quiet'));
    if(!editor.open)editor.showModal();
  }
  return {load,host,page,sync};
}
