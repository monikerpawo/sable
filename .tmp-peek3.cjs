const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
(async()=>{
  const l=await(await fetch('http://127.0.0.1:9981/json/list')).json();
  const t=l.find(x=>x.type==='page');
  const ws=new WebSocket(t.webSocketDebuggerUrl);await new Promise(r=>ws.onopen=r);
  let i=0;const p=new Map();
  ws.onmessage=m=>{const d=JSON.parse(m.data);if(d.id&&p.has(d.id)){p.get(d.id)(d.result);p.delete(d.id)}};
  const ev=(e)=>new Promise(r=>{const n=++i;p.set(n,r);ws.send(JSON.stringify({id:n,method:'Runtime.evaluate',params:{expression:e,returnByValue:true}}))});
  const b=await ev('document.body?document.body.innerText.slice(0,400):""');
  console.log('BODY',JSON.stringify(b.result&&b.result.value));
  const x=await ev('JSON.stringify([...document.querySelectorAll("input,button,a,[role=button]")].map(function(e){return e.tagName+"#"+e.id+"|"+(e.innerText||"").trim().slice(0,30)+"|vis="+!!e.offsetParent}))');
  console.log('EL',x.result&&x.result.value);
  const h=await ev('location.href');console.log('URL',h.result&&h.result.value);
  ws.close();
})();

