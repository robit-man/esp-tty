import {wsconnect} from '@nats-io/nats-core';
import {brokerCandidates,brokerRoutes,capabilityToken} from './shared/tty-broker.mjs';
import {RacingSocket} from './shared/tty-noise.mjs';
import registry from './esp-ble-registry.json';
import {BleSession, collectSnapshot} from './esp-ble-session.mjs';

const $=id=>document.getElementById(id);
const state=s=>{$('state').textContent=s};
const error=s=>{$('error').textContent=s||''};
let session=null, generation=0, timer=null, busy=false, running=false;
let routes=brokerRoutes(registry.routes);
const network={relay:false,browserRoutes:token=>brokerCandidates(routes,token,wsconnect,false)};
const makeSocket=key=>new RacingSocket('relay.',capabilityToken(key),false,network);
function buttons(){
  $('start').disabled=busy||running;
  $('stop').disabled=busy||!running;
  $('clear').disabled=busy;
  $('seconds').disabled=busy||running;
}
function reset(){
  generation++;clearTimeout(timer);timer=null;session?.close();session=null;
  busy=running=false;buttons();$('pair').hidden=false;$('scan').hidden=true;$('connect').disabled=false;
  draw({total:0,dropped:0,remainingMs:0,running:false,rows:[]});
  state('DISCONNECTED');
}
function draw(s){
  running=s.running;$('count').textContent=s.total;
  $('remaining').textContent=Math.ceil(s.remainingMs/1000)+'s';
  $('drops').textContent=s.dropped;
  const tbody=$('rows');tbody.replaceChildren();
  if(!s.rows.length){const r=tbody.insertRow();const cell=r.insertCell();cell.colSpan=6;cell.textContent='No observations';}
  for(const o of [...s.rows].sort((a,b)=>b.rssi-a.rssi||a.id-b.id)){
    const r=tbody.insertRow();r.insertCell().textContent='#'+String(o.id).padStart(2,'0');
    const sig=r.insertCell();
    for(let i=0;i<4;i++){const bar=document.createElement('span');bar.className='signal'+(o.rssi>=-95+i*15?' on':'');sig.append(bar);}
    sig.append(document.createTextNode(' '+o.rssi+' dBm'));
    for(const v of [o.hits,o.services,o.connectable?'Yes':'No',Math.floor(o.ageMs/1000)+'s'])r.insertCell().textContent=v;
  }
  buttons();
}
async function action(op,args={}){
  if(!session||busy)return;const s=session,g=generation;busy=true;buttons();clearTimeout(timer);
  try{
    const first=await s.request(op,args);
    const snapshot=await collectSnapshot(first,s);
    if(g===generation){draw(snapshot);error('');}
  }catch(e){if(g===generation){error(e.message);if(!s.ready){reset();return;}}}
  finally{if(g===generation){busy=false;buttons();timer=setTimeout(()=>action('status'),1200);}}
}
$('pair-form').addEventListener('submit',async e=>{
  e.preventDefault();reset();error('');const key=$('key').value.trim(),password=$('password').value;
  $('key').value=$('password').value='';$('connect').disabled=true;state('CONNECTING');
  const g=generation;
  try{
    const s=session=new BleSession(makeSocket(key),password);
    s.onDisconnect=reason=>{if(g===generation){reset();error(reason||'TTY disconnected. Reconnect to start a new scan.');}};
    await s.connect();
    if(g!==generation)return;
    $('carrier').textContent='Encrypted TTY · '+(s.socket.route||'relay');
    $('pair').hidden=true;$('scan').hidden=false;state('AUTHENTICATED');
    await action('status');
  }catch(ex){if(g===generation){reset();error(ex.message);}}
});
$('start').onclick=()=>action('start',{seconds:Number($('seconds').value)});
$('stop').onclick=()=>action('stop');$('clear').onclick=()=>action('clear');
$('disconnect').onclick=()=>reset();
document.addEventListener('visibilitychange',()=>{
  // Do not continue collecting remotely when the operator leaves this page.
  if(document.hidden&&session){reset();error('Session closed when the page was hidden.');}
});
window.addEventListener('pagehide',()=>reset());
