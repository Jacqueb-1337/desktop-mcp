// Pure action definitions, typed interpolation, result classification and formatting.
// This module never executes commands or interprets stdout as code.
export const types=['button','toggle','slider','text','number','select','monitor','graph','form'];
export const parsers=['text','number','boolean','json','lines','exit'];
export const contexts={user:'user_command',elevated_user:'elevated_user_command',system:'admin_command'};
export const defaultLayout=['volume','mute','cpu','memory','disk','message','system'];
const read=(id,title,icon,command,extra={})=>({id,title,icon,type:'monitor',platform:'windows',context:'user',read:command,parser:'text',format:'{{value}}',width:1,...extra});
const run=(id,title,icon,command,extra={})=>({id,title,icon,type:'button',platform:'windows',context:'user',command,parser:'text',format:'{{value}}',width:1,...extra});
const linux=(id,title,icon,command,extra={})=>read(id,title,icon,command,{platform:'linux',...extra});
export const catalog=[
  {id:'volume',title:'Volume',icon:'♫',type:'slider',platform:'windows',context:'user',native:'volume',nativeRead:'volume_state',min:0,max:100,step:1,parser:'number',format:'{{value}}%',width:2},
  {id:'mute',title:'Mute audio',icon:'◉',type:'toggle',platform:'windows',context:'user',native:'mute',nativeRead:'mute_state',parser:'boolean',format:'{{value}}',width:1},
  read('cpu','CPU usage','▥',"(Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average",{parser:'number',format:'{{value}}%',type:'graph',min:0,max:100,refresh:15}),
  read('memory','Memory','▤',"$o=Get-CimInstance Win32_OperatingSystem; [math]::Round(100*(1-$o.FreePhysicalMemory/$o.TotalVisibleMemorySize),1)",{parser:'number',format:'{{value}}%',type:'graph',min:0,max:100,refresh:15}),
  read('disk','SSD free','▣',"[math]::Round((Get-PSDrive -Name C).Free/1GB,1)",{parser:'number',format:'{{value}} GB'}),
  read('gpu','GPU utilization','▥',"nvidia-smi --query-gpu=utilization.gpu --format=csv,noheader,nounits | Select-Object -First 1",{parser:'number',format:'{{value}}%',type:'graph',min:0,max:100,description:'NVIDIA GPU only'}),
  read('vram','GPU memory','▣',"nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader,nounits",{format:'{{value}} MB',description:'NVIDIA GPU only'}),
  read('gpu-temp','GPU temperature','°',"nvidia-smi --query-gpu=temperature.gpu --format=csv,noheader,nounits | Select-Object -First 1",{parser:'number',format:'{{value}} °C',description:'NVIDIA GPU only'}),
  read('uptime','Uptime','◷',"$o=Get-CimInstance Win32_OperatingSystem; [math]::Round(((Get-Date)-$o.LastBootUpTime).TotalHours,1)",{parser:'number',format:'{{value}} hours'}),
  read('system','System information','▣',"Get-CimInstance Win32_OperatingSystem | Select-Object Caption,LastBootUpTime,FreePhysicalMemory,TotalVisibleMemorySize | Format-List | Out-String",{width:2}),
  read('network','IP addresses','⌁',"Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -ne '127.0.0.1'} | Select-Object InterfaceAlias,IPAddress | Format-Table -AutoSize | Out-String",{width:2}),
  read('adapters','Network adapters','⌁',"Get-NetAdapter | Select-Object Name,Status,LinkSpeed | Format-Table -AutoSize | Out-String",{width:2}),
  read('drives','Mapped drives','▣',"Get-PSDrive -PSProvider FileSystem | Select-Object Name,Root,DisplayRoot,@{N='FreeGB';E={[math]::Round($_.Free/1GB,1)}} | Format-Table -AutoSize | Out-String",{width:2}),
  read('processes','Top processes','☷',"Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 Name,Id,@{N='MemoryMB';E={[math]::Round($_.WorkingSet64/1MB)}} | Format-Table -AutoSize | Out-String",{width:2}),
  run('message','Send message','▣',"",{native:'message',type:'text',placeholder:'Message to display',format:'Message sent',width:2}),
  run('ping','Ping host','⌁',"$h={{value}}; if(Test-Connection -ComputerName $h -Count 1 -Quiet){'Reachable'}else{throw 'Unreachable'}",{type:'text',placeholder:'Hostname or IP',width:2}),
  run('app','Launch application','↗',"$p={{value}}; Start-Process -FilePath $p -ErrorAction Stop; 'Launch requested'",{type:'text',placeholder:'Executable path',confirm:true,width:2}),
  run('app-status','Application status','◉',"$p={{value}}; if(Get-Process -Name $p -ErrorAction SilentlyContinue){'Running'}else{'Not running'}",{type:'text',placeholder:'Process name'}),
  run('service-status','Service status','◉',"$n={{value}}; (Get-Service -Name $n -ErrorAction Stop).Status.ToString()",{type:'text',placeholder:'Service name'}),
  run('service-start','Start service','▷',"$n={{value}}; Start-Service -Name $n -ErrorAction Stop; (Get-Service -Name $n).Status.ToString()",{type:'text',context:'elevated_user',placeholder:'Service name',confirm:true}),
  run('service-stop','Stop service','□',"$n={{value}}; Stop-Service -Name $n -ErrorAction Stop; (Get-Service -Name $n).Status.ToString()",{type:'text',context:'elevated_user',placeholder:'Service name',confirm:true}),
  run('service-restart','Restart service','↻',"$n={{value}}; Restart-Service -Name $n -ErrorAction Stop; (Get-Service -Name $n).Status.ToString()",{type:'text',context:'elevated_user',placeholder:'Service name',confirm:true}),
  run('lock','Lock PC','▣',"rundll32.exe user32.dll,LockWorkStation",{confirm:true,format:'Lock requested'}),
  run('restart','Restart PC','↻',"shutdown.exe /r /t 0; if($LASTEXITCODE -ne 0){throw 'Restart failed'}",{confirm:true,format:'Restart requested'}),
  run('shutdown','Shut down PC','⏻',"shutdown.exe /s /t 0; if($LASTEXITCODE -ne 0){throw 'Shutdown failed'}",{confirm:true,format:'Shutdown requested'}),
  linux('linux-uptime','Uptime (Linux)','◷',"uptime -p"),
  linux('linux-memory','Memory (Linux)','▤',"free -m",{width:2}),
  linux('linux-disk','Disk usage (Linux)','▣',"df -h /",{width:2}),
  linux('linux-load','Load average (Linux)','▥',"cat /proc/loadavg"),
  linux('linux-network','IP addresses (Linux)','⌁',"ip -brief address",{width:2}),
  linux('linux-processes','Top processes (Linux)','☷',"ps -eo pid,comm,%cpu,%mem --sort=-%mem | head -11",{width:2}),
];
export function getAction(id,custom=[]){return custom.find(x=>x.id===id)||catalog.find(x=>x.id===id)}
export function normalize(raw,elapsed=0){
  const outer=raw&&typeof raw==='object'?raw:{};
  const first=outer.outcome&&typeof outer.outcome==='object'?outer.outcome:outer;
  const nested=first.data&&typeof first.data==='object'&&first.data.outcome?first.data.outcome:first;
  const data=nested.data&&typeof nested.data==='object'?nested.data:nested;
  const executed=nested.executed??first.executed, pending=nested.pending??first.pending;
  const runId=first.run_id??outer.run_id;
  const exit=typeof data.exit_code==='number'?data.exit_code:null;
  const stdout=typeof data.stdout==='string'?data.stdout:'',stderr=typeof data.stderr==='string'?data.stderr:'';
  const timedOut=data.timed_out===true||data.timedOut===true||nested.timed_out===true;
  const message=String(nested.message??nested.reason??first.message??first.reason??outer.message??'');
  const state=pending===true?'pending':executed===false?'denied':timedOut?'timeout':exit===null?'unknown':exit===0?'success':'error';
  return {state,runId,stdout,stderr,exit_code:exit,duration_ms:elapsed,truncated:data.truncated===true||nested.truncated===true,executed,pending,message,raw};
}
const safePath=(obj,path)=>path.split('.').reduce((v,k)=>v&&typeof v==='object'&&Object.hasOwn(v,k)&&!['__proto__','prototype','constructor'].includes(k)?v[k]:undefined,obj);
export function parseResult(r,parser='text',path=''){
  const text=r.stdout.trim();
  if(r.state!=='success')return {value:undefined,json:null,issue:null};
  if(r.truncated&&parser!=='text'&&parser!=='exit')return {issue:'Output was truncated; cannot safely parse it'};
  if(parser==='exit')return {value:r.exit_code,json:null};
  if(parser==='text')return {value:text,json:null};
  if(parser==='number'){
    if(!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(text)||!Number.isFinite(Number(text)))return {issue:'Expected one numeric value'};
    return {value:Number(text),json:null};
  }
  if(parser==='boolean'){
    if(/^(true|1|on)$/i.test(text))return {value:true,json:null};
    if(/^(false|0|off)$/i.test(text))return {value:false,json:null};
    return {issue:'Expected true or false'};
  }
  if(parser==='lines')return {value:text.split(/\r?\n/).filter(Boolean),json:null};
  if(parser==='json')try{
    const json=JSON.parse(text),value=path?safePath(json,path):json;
    if(value===undefined)return {issue:'JSON field not found',json};
    return {value,json};
  }catch{return {issue:'Output is not valid JSON'}};
  return {issue:'Unknown parser'};
}
export function displayValue(v){return v===undefined||v===null?'':typeof v==='object'?JSON.stringify(v,null,2):String(v)}
export function formatResult(template,r,parsed){
  const source={stdout:r.stdout,stderr:r.stderr,exit_code:r.exit_code,duration_ms:r.duration_ms,value:parsed.value,json:parsed.json,state:r.state};
  return String(template||'{{value}}').replace(/\{\{\s*([a-zA-Z_][\w.]*)\s*\}\}/g,(_,key)=>displayValue(safePath(source,key))).slice(0,12000);
}
function quote(v,platform){const s=String(v);return platform==='linux'?"'"+s.replace(/'/g,"'\\''")+"'":"'"+s.replace(/'/g,"''")+"'"}
function inputLiteral(v,spec,platform){
  if(spec.type==='number'||spec.type==='slider'){
    if(v===''||v===null||v===undefined)throw Error('Enter a numeric value');
    const n=Number(v);if(!Number.isFinite(n)||n<(spec.min??-1e9)||n>(spec.max??1e9))throw Error('Value outside allowed range');return String(n);
  }
  if(spec.type==='toggle'){if(typeof v!=='boolean')throw Error('Expected a toggle value');return platform==='linux'?String(v):v?'$true':'$false'}
  if(spec.type==='select'&&!spec.options?.includes(String(v)))throw Error('Select an allowed option');
  if(v===undefined||v===null||String(v).length>1000||String(v).includes('\0'))throw Error('Invalid text input');
  return quote(v,platform);
}
export function interpolate(command,definition,values={}){
  const text=String(command||'');
  const fields=definition.type==='form'?definition.fields||[]:[{...definition,id:'value'}];
  const result=text.replace(/\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}/g,(_,key)=>{
    const spec=fields.find(f=>f.id===key);
    if(!spec||!Object.hasOwn(values,key))throw Error('Missing input: '+key);
    return inputLiteral(values[key],spec,definition.platform);
  });
  if(/\{\{|\}\}/.test(result))throw Error('Unsupported template placeholder');
  if(!result.trim()||new TextEncoder().encode(result).length>2000)throw Error('Command must be 1–2000 UTF-8 bytes');
  return result;
}
export function validateDefinition(d){
  if(!d||typeof d!=='object'||typeof d.id!=='string'||!/^custom-[a-z0-9-]{1,64}$/.test(d.id))throw Error('Invalid action ID');
  if(typeof d.title!=='string'||!d.title.trim()||d.title.length>80||!types.includes(d.type)||!parsers.includes(d.parser)||!Object.hasOwn(contexts,d.context)||!['windows','linux'].includes(d.platform))throw Error('Invalid action definition');
  if(![1,2].includes(d.width)||typeof d.format!=='string'||d.format.length>1000)throw Error('Invalid display settings');
  for(const key of ['command','read','on','off'])if(d[key]!==undefined&&(typeof d[key]!=='string'||new TextEncoder().encode(d[key]).length>2000))throw Error('Command exceeds 2000 bytes');
  if(d.type==='monitor'||d.type==='graph'){if(!d.read?.trim())throw Error('Enter a refresh command')}
  else if(d.type==='toggle'){if(!d.on?.trim()||!d.off?.trim())throw Error('Enter both toggle commands')}
  else if(!d.command?.trim())throw Error('Enter a command');
  if(['slider','number','graph'].includes(d.type)&&(!Number.isFinite(d.min)||!Number.isFinite(d.max)||!Number.isFinite(d.step)||d.min>=d.max||d.step<=0))throw Error('Invalid range or step');
  if(d.type==='select'&&(!Array.isArray(d.options)||!d.options.length||d.options.length>30||d.options.some(x=>typeof x!=='string'||!x.trim()||x.length>100)))throw Error('Enter 1–30 choices');
  if(d.type==='form'){
    if(!Array.isArray(d.fields)||!d.fields.length||d.fields.length>8)throw Error('Enter 1–8 input fields');
    const ids=new Set();
    for(const f of d.fields){
      if(!f||!/^[a-zA-Z_][a-zA-Z0-9_]{0,31}$/.test(f.id)||ids.has(f.id)||!['text','number','toggle'].includes(f.type)||typeof f.label!=='string'||f.label.length>80)throw Error('Invalid or duplicate form field');
      ids.add(f.id);
    }
  }
  if(d.native!==undefined||d.nativeRead!==undefined||d.refresh!==undefined)throw Error('Custom actions cannot silently schedule native operations');
  return d;
}
export function moveItem(items,from,to){if(!Number.isInteger(from)||!Number.isInteger(to)||from<0||to<0||from>=items.length||to>=items.length)return [...items];const next=[...items];next.splice(to,0,next.splice(from,1)[0]);return next}
export function cleanProfile(profile){
  const custom=[];const ids=new Set();
  for(const d of Array.isArray(profile?.custom)?profile.custom.slice(0,80):[])try{validateDefinition(d);if(!ids.has(d.id)){ids.add(d.id);custom.push(d)}}catch{}
  const layouts=Object.create(null);
  for(const [host,items] of Object.entries(profile?.layouts||{}).slice(0,100)){
    if(!/^[a-f0-9]{32}$/.test(host)||!Array.isArray(items))continue;
    layouts[host]=[...new Set(items.filter(id=>typeof id==='string'&&getAction(id,custom)))].slice(0,80);
  }
  return {version:1,layouts,custom};
}
