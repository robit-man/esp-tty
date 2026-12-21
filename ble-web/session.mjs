const encode=new TextEncoder();
export class BleSession {
  constructor(socket,password,timeoutMs=8000){
    this.socket=socket;this.password=password;this.timeoutMs=timeoutMs;
    this.ready=false;this.closed=false;this.challenged=false;this.pending=new Map();this.id=0;
  }
  connect(){
    return new Promise((resolve,reject)=>{
      const fail=msg=>{clearTimeout(timer);reject(new Error(msg));this.finish(msg);this.socket.close();};
      const timer=setTimeout(()=>fail('TTY authentication timed out'),25000);
      this.socket.onopen=()=>this.socket.send(JSON.stringify({type:'hello',v:1,user:'ble-web',gpio:1}));
      this.socket.onclose=event=>{
        clearTimeout(timer);
        const message=event?.secureError||'TTY disconnected';
        this.finish(message);reject(new Error(message));
      };
      this.socket.onmessage=({data})=>{
        if(typeof data!=='string')return;
        let m;try{m=JSON.parse(data);}catch{return fail('Invalid TTY control');}
        if(m.type==='gpio-auth'){
          if(m.error)return fail(m.error);
          if(!this.password)return fail('Configure a locked room first');
          this.challenged=true;
          this.socket.send(encode.encode(this.password+'\r'));
          this.password='';
        }else if(m.type==='gpio-ready'&&m.v===1){
          if(!this.challenged)return fail('Node room must be locked');
          clearTimeout(timer);this.ready=true;resolve();
        }else if(m.type==='ble-result'&&m.v===1){
          const pending=this.pending.get(m.id);
          if(!pending)return;
          clearTimeout(pending.timer);this.pending.delete(m.id);
          if(m.ok)pending.resolve(m);else pending.reject(new Error(m.error||'BLE request failed'));
        }else if(m.type==='error')fail(m.message||m.code||'TTY rejected the request');
      };
    });
  }
  request(op,args={}){
    if(!this.ready||this.closed)return Promise.reject(new Error('TTY not authenticated'));
    if(this.pending.size>=1)return Promise.reject(new Error('BLE request already pending'));
    const id=++this.id;
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{this.pending.delete(id);reject(new Error('BLE relay request timed out'));},this.timeoutMs);
      this.pending.set(id,{resolve,reject,timer});
      try{this.socket.send(JSON.stringify({...args,type:'ble',v:1,id,op}));}
      catch(e){clearTimeout(timer);this.pending.delete(id);reject(e);}
    });
  }
  finish(reason){
    if(this.closed)return;
    this.closed=true;this.ready=false;this.password='';
    for(const p of this.pending.values()){clearTimeout(p.timer);p.reject(new Error(reason));}
    this.pending.clear();this.onDisconnect?.(reason);
  }
  close(){
    if(this.closed)return;
    if(this.ready){try{this.socket.send(JSON.stringify({type:'bye'}));}catch{}}
    this.finish('Disconnected');this.socket.close();
  }
}
export async function collectSnapshot(first,session){
  if(!Array.isArray(first.rows)||first.rows.length>12||first.total>96)throw new Error('Invalid BLE snapshot');
  const rows=[...first.rows];let next=first.next, last=first;
  // Page by natural insertion order; no duplicate or cross-session rows.
  for(let i=0;next!==0;i++){
    if(i>=7||!Number.isInteger(next)||next<=last.start||next>96)throw new Error('Invalid BLE page');
    const page=await session.request('status',{start:next});
    if(page.scan!==first.scan)return collectSnapshot({...page,rows:[],next:0,total:0,start:0},session);
    if(!Array.isArray(page.rows)||page.rows.length>12||page.start!==next||rows.length+page.rows.length>96)throw new Error('Invalid BLE page');
    rows.push(...page.rows);next=page.next;last=page;
  }
  return {...last,rows};
}
