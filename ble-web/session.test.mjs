import test from 'node:test';
import assert from 'node:assert/strict';
import {BleSession,collectSnapshot} from './session.mjs';
class Socket{
  sent=[];closed=false;
  send(v){this.sent.push(v)}
  close(){this.closed=true;this.onclose?.({});}
  message(m){this.onmessage?.({data:JSON.stringify(m)});}
}
const base={type:'ble-result',v:1,id:1,ok:true,scan:2,start:0,next:0,total:0,rows:[],running:true,remainingMs:1000,dropped:0};
async function connect(){
  const socket=new Socket(), session=new BleSession(socket,'test-password',30);
  const done=session.connect();socket.onopen();
  assert.equal(JSON.parse(socket.sent[0]).gpio,1);
  socket.message({type:'ready',v:1});socket.message({type:'gpio-auth',v:1});
  assert.equal(new TextDecoder().decode(socket.sent[1]),'test-password\r');
  socket.message({type:'gpio-ready',v:1});await done;return {socket,session};
}
test('locked room authentication, request correlation and rejection',async()=>{
  const {socket,session}=await connect();
  const done=session.request('start',{seconds:10});
  const request=JSON.parse(socket.sent.at(-1));assert.deepEqual(request,{seconds:10,type:'ble',v:1,id:1,op:'start'});
  socket.message({...base,id:2});socket.message(base);assert.equal((await done).running,true);
  const bad=session.request('status');
  socket.message({...base,id:2,ok:false,error:'Busy'});
  await assert.rejects(bad,/Busy/);session.close();assert.equal(socket.closed,true);
});
test('open rooms rejected',async()=>{
  const socket=new Socket(),session=new BleSession(socket,'test-password');
  const done=session.connect();socket.onopen();socket.message({type:'gpio-ready',v:1});
  await assert.rejects(done,/locked/);assert.equal(socket.closed,true);
});
test('timeout and disconnect reject pending requests',async()=>{
  const {socket,session}=await connect();
  await assert.rejects(session.request('status'),/timed out/);
  const pending=session.request('status');socket.close();
  await assert.rejects(pending,/disconnected/i);assert.equal(session.ready,false);
});
test('pagination collects bounded snapshot',async()=>{
  const rows=Array.from({length:12},(_,i)=>({id:i+1}));
  const first={...base,total:13,rows,next:12};
  const full=await collectSnapshot(first,{request:async(op,args)=>{
    assert.equal(op,'status');assert.equal(args.start,12);
    return {...first,rows:[{id:13}],start:12,next:0};
  }});
  assert.equal(full.rows.length,13);
});
test('scan rollover never mixes IDs',async()=>{
  const result=await collectSnapshot({...base,total:13,rows:[{id:1}],next:12},{request:async()=>({...base,scan:0})});
  assert.deepEqual(result.rows,[]);assert.equal(result.total,0);
});
test('malformed page rejected',async()=>{
  await assert.rejects(collectSnapshot({...base,next:12},{request:async()=>({...base,start:0,rows:[]})}),/Invalid BLE page/);
});
