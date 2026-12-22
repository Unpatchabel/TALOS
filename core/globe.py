"""Self-contained canvas globe embedded in the Streamlit dashboard."""

import json


def globe_html(events, status):
    # JSON is data, not markup. Escape the script closing sequence defensively.
    payload = json.dumps(events, ensure_ascii=True).replace("<", "\\u003c")
    status_text = json.dumps(status, ensure_ascii=True).replace("<", "\\u003c")
    return r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}html,body{margin:0;height:100%;background:transparent;color:#ffdbac;font-family:ui-monospace,Consolas,monospace}
.shell{height:100vh;position:relative;overflow:hidden;border-radius:9px;border:1px solid rgba(202,166,107,.37);background:radial-gradient(ellipse at 50% 46%,rgba(114,85,42,.22),rgba(16,14,11,.96) 68%);box-shadow:inset 0 0 55px rgba(11,9,7,.9)}
.shell:before{content:'';position:absolute;inset:0;pointer-events:none;background:repeating-linear-gradient(0deg,transparent 0 7px,rgba(207,173,106,.025) 8px 9px)}
.label{position:absolute;top:14px;left:16px;color:#d7b87e;font-size:10px;letter-spacing:.16em;z-index:2}
.hint{position:absolute;bottom:11px;left:15px;right:15px;color:#c0af98;font-size:10px;line-height:1.35;z-index:2;pointer-events:none}
canvas{height:100%;width:100%;display:block;cursor:grab;touch-action:none}canvas.drag{cursor:grabbing}
.detail{position:absolute;right:12px;bottom:33px;max-width:min(245px,72%);padding:10px 12px;border-left:2px solid #c9a66b;background:rgba(23,19,14,.94);box-shadow:0 8px 24px #0d0b08;z-index:3;font:11px/1.4 ui-monospace,Consolas,monospace;pointer-events:auto}
.detail strong{display:block;color:#f1e2c8;margin-bottom:4px;font-size:12px}.detail span{display:block;color:#dfc18e}.detail a{color:#e4c48d;display:inline-block;margin-top:6px;text-decoration:underline}.detail[hidden]{display:none}
.status{position:absolute;top:31px;left:16px;color:#ad9b81;font-size:10px;max-width:80%;z-index:2;pointer-events:none}
.controls{position:absolute;right:11px;top:10px;display:flex;gap:4px;z-index:4}.controls button{border:1px solid #80653e;background:#2a2218;color:#ead1a1;cursor:pointer;padding:4px 7px;font-size:12px}.controls button:hover,.controls button:focus{background:#46351f;outline:1px solid #e3bc7d}
.controls button:disabled{opacity:.4;cursor:default}
.zoom-value{min-width:38px;padding:5px 2px;color:#ead1a1;font-size:10px;text-align:right}
</style></head><body><div class="shell"><div class="label">◈ GLOBAL DISCLOSURE LENS</div><div class="status" id="status"></div><canvas id="earth" aria-label="Interactive globe of confirmed breach disclosures"></canvas><div class="controls"><button id="pause" title="Pause or resume rotation" aria-label="Pause rotation">Ⅱ</button><button id="minus" title="Zoom out" aria-label="Zoom out" disabled>−</button><button id="plus" title="Zoom in" aria-label="Zoom in">+</button><span class="zoom-value" id="zoomValue">100%</span></div><div class="detail" id="detail" hidden></div><div class="hint">DRAG TO ROTATE · SCROLL TO ZOOM · HOVER OR CLICK A DOT<br>Markers show country-level reports or filing jurisdictions, not attack origin.</div></div>
<script>
const events=__EVENTS__, sourceStatus=__STATUS__;
const canvas=document.getElementById('earth'), ctx=canvas.getContext('2d'), detail=document.getElementById('detail');
document.getElementById('status').textContent=sourceStatus;
// Simplified continent silhouettes; intentionally decorative, not political borders.
const land=[
[[-168,67],[-150,70],[-135,60],[-125,49],[-123,40],[-117,32],[-109,31],[-105,25],[-97,16],[-91,18],[-86,22],[-83,27],[-81,30],[-75,35],[-67,45],[-61,51],[-54,52],[-60,59],[-79,63],[-96,72],[-116,72],[-137,69],[-158,72]],
[[-82,13],[-76,8],[-79,0],[-75,-9],[-69,-17],[-70,-24],[-66,-33],[-71,-42],[-74,-49],[-69,-55],[-61,-52],[-56,-44],[-50,-30],[-44,-23],[-35,-8],[-38,0],[-50,4],[-60,10],[-68,12]],
[[-51,59],[-44,60],[-39,67],[-42,75],[-48,82],[-57,83],[-61,77],[-54,68]],
[[-11,36],[-5,43],[3,48],[12,55],[22,55],[31,60],[27,69],[37,71],[55,70],[69,74],[88,72],[101,76],[128,71],[143,60],[151,59],[141,50],[130,46],[124,40],[121,32],[114,21],[106,12],[101,1],[110,-7],[115,-8],[119,-1],[123,5],[128,1],[131,-6],[120,-9],[108,-7],[103,-1],[100,8],[93,17],[85,22],[78,28],[71,25],[65,25],[58,27],[50,31],[44,35],[36,37],[28,41],[20,40],[14,45],[8,43],[3,38]],
[[-17,36],[-6,36],[11,37],[24,33],[32,31],[37,20],[43,12],[51,11],[46,2],[41,-8],[35,-18],[32,-27],[28,-34],[19,-35],[14,-30],[12,-19],[9,-4],[4,4],[-5,5],[-13,13],[-17,22]],
[[113,-11],[122,-15],[130,-12],[137,-14],[146,-17],[153,-26],[153,-34],[145,-38],[137,-35],[131,-30],[123,-31],[115,-24]],
[[43,-12],[49,-17],[50,-24],[47,-26],[44,-20]],[[166,-34],[178,-40],[174,-46],[168,-45]],
[[130,31],[138,34],[142,42],[145,45]], [[-11,51],[-7,55],[-3,59],[1,58],[1,52]],
];
let yaw=10*Math.PI/180,pitch=15*Math.PI/180,zoom=1,drag=false,paused=false,hold=0,last=performance.now(),hover=-1,selected=-1,points=[];
const rad=Math.PI/180;
function size(){const d=Math.min(devicePixelRatio||1,2),box=canvas.getBoundingClientRect();canvas.width=Math.max(1,Math.round(box.width*d));canvas.height=Math.max(1,Math.round(box.height*d));ctx.setTransform(d,0,0,d,0,0)}
new ResizeObserver(size).observe(canvas);size();
function project(lat,lon,cx,cy,R){let a=lat*rad,b=lon*rad-yaw,c=Math.cos(a),x=c*Math.sin(b),z=c*Math.cos(b),y=Math.sin(a);let yy=y*Math.cos(pitch)-z*Math.sin(pitch),depth=y*Math.sin(pitch)+z*Math.cos(pitch);return {x:cx+R*x,y:cy-R*yy,z:depth}}
function line(coords,cx,cy,R,color,width){ctx.beginPath();let down=false;for(const [lon,lat] of coords){const p=project(lat,lon,cx,cy,R);if(p.z>.015){if(!down)ctx.moveTo(p.x,p.y);else ctx.lineTo(p.x,p.y);down=true}else down=false}ctx.strokeStyle=color;ctx.lineWidth=width;ctx.stroke()}
function detailFor(i){if(i<0){detail.hidden=true;return}const e=events[i];detail.replaceChildren();const title=document.createElement('strong');title.textContent=e.title;detail.append(title);for(const txt of [e.country+' · '+(e.location_basis||'Filing jurisdiction'),'Disclosed '+e.reported,(e.category||'Data breach disclosure'),(e.source_name||'Public disclosure index')]){let s=document.createElement('span');s.textContent=txt;detail.append(s)}const link=document.createElement('a');link.href=e.url;link.target='_blank';link.rel='noopener noreferrer';link.textContent='Read cited source ↗';detail.append(link);if(e.dataset_url){const src=document.createElement('a');src.href=e.dataset_url;src.target='_blank';src.rel='noopener noreferrer';src.textContent='ICCSO dataset (CC BY 4.0) ↗';detail.append(src)}detail.hidden=false}
function render(t){const dt=Math.min(t-last,50);last=t;if(!drag&&!paused&&t>hold&&!matchMedia('(prefers-reduced-motion: reduce)').matches)yaw=(yaw+dt*.00010)%(Math.PI*2);
const w=canvas.clientWidth,h=canvas.clientHeight,cx=w*.5,cy=h*.49,R=Math.min(w*.44,h*.395)*zoom;ctx.clearRect(0,0,w,h);
let aura=ctx.createRadialGradient(cx,cy,R*.5,cx,cy,R*1.36);aura.addColorStop(0,'rgba(212,168,93,.10)');aura.addColorStop(.74,'rgba(212,168,93,.04)');aura.addColorStop(1,'rgba(212,168,93,0)');ctx.fillStyle=aura;ctx.beginPath();ctx.arc(cx,cy,R*1.36,0,7);ctx.fill();
let fill=ctx.createRadialGradient(cx-R*.28,cy-R*.33,R*.05,cx,cy,R);fill.addColorStop(0,'rgba(91,70,39,.37)');fill.addColorStop(.65,'rgba(45,35,23,.56)');fill.addColorStop(1,'rgba(16,14,11,.89)');ctx.fillStyle=fill;ctx.beginPath();ctx.arc(cx,cy,R,0,7);ctx.fill();
for(let lat=-60;lat<=60;lat+=30){let c=[];for(let lon=-180;lon<=180;lon+=3)c.push([lon,lat]);line(c,cx,cy,R,'rgba(202,167,105,.20)',.8)}
for(let lon=-180;lon<180;lon+=30){let c=[];for(let lat=-89;lat<=89;lat+=3)c.push([lon,lat]);line(c,cx,cy,R,'rgba(202,167,105,.19)',.8)}
for(const p of land){for(let n=0;n<p.length;n++){let a=p[n],b=p[(n+1)%p.length],c=[];let dl=b[0]-a[0];if(Math.abs(dl)>180)dl-=Math.sign(dl)*360;for(let j=0;j<=12;j++){let f=j/12;c.push([a[0]+dl*f,a[1]+(b[1]-a[1])*f])}line(c,cx,cy,R,'rgba(226,186,114,.60)',1)}}
ctx.strokeStyle='rgba(231,193,120,.66)';ctx.lineWidth=1.5;ctx.shadowColor='#c69a58';ctx.shadowBlur=15;ctx.beginPath();ctx.arc(cx,cy,R,0,7);ctx.stroke();ctx.shadowBlur=0;
points=[];const groups={};events.forEach((e,i)=>{let n=groups[e.country]||0;groups[e.country]=n+1;let angle=n*2.4,r=Math.sqrt(n)*7;let p=project(e.lat,e.lon,cx,cy,R);if(p.z<=0)return;p.x+=Math.cos(angle)*r;p.y+=Math.sin(angle)*r;points.push({i,x:p.x,y:p.y});const active=i===hover||i===selected;ctx.shadowColor='#b98747';ctx.shadowBlur=active?22:13;ctx.fillStyle=active?'#fff1c5':'#d4a668';ctx.beginPath();ctx.arc(p.x,p.y,active?5.5:3.2,0,7);ctx.fill();ctx.shadowBlur=0;ctx.strokeStyle='rgba(231,193,120,.55)';ctx.beginPath();ctx.arc(p.x,p.y,active?11:7,0,7);ctx.stroke()});requestAnimationFrame(render)}
requestAnimationFrame(render);
function nearest(ev){const box=canvas.getBoundingClientRect(),x=ev.clientX-box.left,y=ev.clientY-box.top;let best=-1,dist=15;for(const p of points){const d=Math.hypot(x-p.x,y-p.y);if(d<dist){best=p.i;dist=d}}return best}
let px=0,py=0,moved=false;canvas.addEventListener('pointerdown',e=>{drag=true;moved=false;px=e.clientX;py=e.clientY;canvas.setPointerCapture(e.pointerId);canvas.classList.add('drag');hold=performance.now()+3500});canvas.addEventListener('pointermove',e=>{if(drag){let dx=e.clientX-px,dy=e.clientY-py;px=e.clientX;py=e.clientY;if(Math.abs(dx)+Math.abs(dy)>1)moved=true;yaw-=dx*.008;pitch=Math.max(-1.25,Math.min(1.25,pitch+dy*.008));hold=performance.now()+3500}else{hover=nearest(e);canvas.style.cursor=hover>=0?'pointer':'grab';if(selected<0)detailFor(hover)}});canvas.addEventListener('pointerup',e=>{if(!moved){selected=nearest(e);detailFor(selected)}drag=false;canvas.classList.remove('drag')});canvas.addEventListener('pointerleave',()=>{hover=-1;if(selected<0)detailFor(-1)});
function setZoom(value){zoom=Math.max(1,Math.min(1.6,value));document.getElementById('zoomValue').textContent=Math.round(zoom*100)+'%';document.getElementById('minus').disabled=zoom<=1;hold=performance.now()+3500}
canvas.addEventListener('wheel',e=>{e.preventDefault();setZoom(zoom*(e.deltaY>0?.91:1.09))},{passive:false});
document.getElementById('pause').onclick=e=>{paused=!paused;e.target.textContent=paused?'▶':'Ⅱ';e.target.setAttribute('aria-label',paused?'Resume rotation':'Pause rotation')};
document.getElementById('plus').onclick=()=>setZoom(zoom*1.15);document.getElementById('minus').onclick=()=>setZoom(zoom/1.15);
</script></body></html>'''.replace('__EVENTS__', payload).replace('__STATUS__', status_text)
