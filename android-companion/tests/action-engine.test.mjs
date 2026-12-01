import test from 'node:test';
import assert from 'node:assert/strict';
import {catalog,defaultLayout,normalize,parseResult,formatResult,interpolate,moveItem,cleanProfile,validateDefinition} from '../app/src/main/assets/ui/action-engine.js';

const host='a'.repeat(32);
const def={id:'custom-test',title:'Custom',type:'text',platform:'windows',context:'user',parser:'text',format:'{{value}}',width:2,command:'Write-Output {{value}}',confirm:true};
const response=(stdout,code=0,extra={})=>({host_id:host,outcome:{executed:true,pending:false,data:{outcome:{executed:true,pending:false,data:{stdout,stderr:'',exit_code:code,truncated:false,...extra}}}}});
test('actual gateway command result envelope',()=>{
  const r=normalize(response('42\n'),123);
  assert.equal(r.state,'success');assert.equal(r.stdout,'42\n');assert.equal(r.exit_code,0);
  const p=parseResult(r,'number');assert.equal(p.value,42);assert.equal(formatResult('{{value}}% in {{duration_ms}} ms',r,p),'42% in 123 ms');
});
test('pending, denial, failure, timeout, unknown are distinct',()=>{
  assert.equal(normalize({outcome:{executed:false,pending:true,run_id:'test'}}).state,'pending');
  assert.equal(normalize({outcome:{executed:false,pending:false}}).state,'denied');
  assert.equal(normalize(response('oops',1)).state,'error');
  assert.equal(normalize(response('',1,{timed_out:true})).state,'timeout');
  assert.equal(normalize({outcome:{executed:true,pending:false}}).state,'unknown');
});
test('typed input quoting and range enforcement',()=>{
  assert.equal(interpolate(def.command,def,{value:"a'; Write-Output 'unsafe"}),"Write-Output 'a''; Write-Output ''unsafe'");
  assert.equal(interpolate('printf %s {{value}}',{...def,platform:'linux'},{value:"a'b"}),"printf %s 'a'\\''b'");
  assert.equal(interpolate('set-volume {{value}}',{...def,type:'slider',min:0,max:100},{value:'23'}),'set-volume 23');
  assert.throws(()=>interpolate('set-volume {{value}}',{...def,type:'slider',min:0,max:100},{value:101}));
  assert.throws(()=>interpolate('echo {{value}}',{...def,type:'select',options:['A']},{value:'B'}));
  assert.throws(()=>interpolate('echo {{missing}}',def,{value:'x'}));
});
test('multi-field typed inputs',()=>{
  const f={...def,type:'form',fields:[{id:'name',label:'Name',type:'text'},{id:'amount',label:'Amount',type:'number'}],command:'Write-Output {{name}}; Write-Output {{amount}}'};
  assert.equal(interpolate(f.command,f,{name:"O'Brien",amount:'8'}),"Write-Output 'O''Brien'; Write-Output 8");
});
test('parsers and formatting never evaluate command output',()=>{
  const r=normalize(response('{"status":"Running","n":42,"__proto__":{"bad":true}}'));
  const p=parseResult(r,'json','n');assert.equal(p.value,42);
  assert.equal(formatResult('{{json.status}} {{value}} {{json.__proto__.bad}}',r,p),'Running 42 ');
  assert.equal(parseResult(normalize(response('False')),'boolean').value,false);
  assert.equal(parseResult(normalize(response('12 MB')),'number').issue,'Expected one numeric value');
  assert.match(parseResult(normalize(response('42',0,{truncated:true})),'number').issue,/truncated/);
  assert.deepEqual(parseResult(normalize(response('a\r\nb')),'lines').value,['a','b']);
});
test('layout persistence and custom validation',()=>{
  validateDefinition(def);
  assert.throws(()=>validateDefinition({...def,native:'mute'}));
  assert.throws(()=>validateDefinition({...def,refresh:1}));
  assert.deepEqual(moveItem(['a','b','c'],0,2),['b','c','a']);
  assert.equal(new Set(catalog.map(d=>d.id)).size,catalog.length);
  assert.ok(defaultLayout.every(id=>catalog.some(d=>d.id===id)));
  const p=cleanProfile({custom:[def,{...def,id:'bad'}],layouts:{[host]:['volume','custom-test','bad','volume']}});
  assert.equal(p.custom.length,1);assert.deepEqual(p.layouts[host],['volume','custom-test']);
});
