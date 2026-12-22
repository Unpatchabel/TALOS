"""Self-contained, source-stage progress dial for Domain Investigation."""

from html import escape
import json


def scan_progress_html(domain, percent, stage, elapsed_seconds=0, complete=False, previous_percent=None):
    """Percent reflects completed lookup stages, not elapsed time or vulnerability risk."""
    percent = 100 if complete else min(99, max(1, int(percent)))
    previous = percent if previous_percent is None else max(1, min(percent, int(previous_percent)))
    elapsed = max(0, float(elapsed_seconds))
    target = escape(str(domain))
    label = escape(str(stage))
    state = "FINALIZING" if complete and previous < 100 else ("SCAN FINISHED" if complete else "SCANNING PUBLIC SOURCES")
    milestones = (("DNS", 25), ("RDAP", 50), ("DNS CONTROLS", 70), ("HTTP", 100))
    checks = "".join(
        f'<span class="check {"done" if percent >= mark else "pending"}">{name}</span>'
        for name, mark in milestones
    )
    return r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}html,body{margin:0;height:100%;background:transparent;color:#ead6b3;font-family:Bahnschrift,'Segoe UI',sans-serif}
.shell{height:100vh;min-height:285px;position:relative;overflow:hidden;border:1px solid rgba(202,166,107,.42);border-radius:12px;background:radial-gradient(ellipse at 50% 48%,rgba(117,86,43,.26),rgba(16,14,11,.98) 68%);box-shadow:inset 0 0 55px rgba(11,9,7,.85)}
.shell:before{content:'';position:absolute;inset:0;background:repeating-linear-gradient(0deg,transparent 0 7px,rgba(207,173,106,.028) 8px 9px);pointer-events:none}
.overline{position:absolute;top:16px;left:20px;color:#d7b87e;font:700 11px ui-monospace,Consolas,monospace;letter-spacing:.16em}
.main{height:100%;display:flex;align-items:center;justify-content:center;gap:clamp(25px,6vw,90px);padding:42px 24px 30px}
.dial{flex:none;width:min(50vw,220px);aspect-ratio:1;position:relative;display:grid;place-items:center;isolation:isolate}
.dial:before{content:'';position:absolute;inset:-12px;border-radius:50%;border:1px dashed rgba(219,184,120,.3);animation:orbit 18s linear infinite}
.dial:after{content:'';position:absolute;inset:-24px;border-radius:50%;border:1px solid rgba(194,152,92,.12);box-shadow:0 0 32px rgba(198,145,69,.2)}
.track{position:absolute;inset:0;border-radius:50%;background:conic-gradient(from -90deg,#e9cf96 0%,#bc9153 var(--progress),rgba(199,159,97,.16) var(--progress) 100%);box-shadow:0 0 27px rgba(190,145,79,.26)}
.track:before{content:'';position:absolute;inset:12px;border-radius:50%;background:radial-gradient(circle at 35% 30%,#4a3821,#1b1610 65%);border:1px solid rgba(202,166,107,.37);box-shadow:inset 0 0 25px #0f0d0a}
.number{position:relative;z-index:1;color:#fff0cc;font-size:clamp(47px,9vw,78px);font-weight:800;letter-spacing:-.07em;line-height:1;text-shadow:0 0 24px rgba(205,161,95,.48)}
.number small{font-size:.35em;color:#dfbc80;letter-spacing:0;margin-left:4px}
.details{max-width:360px;min-width:220px}.details .state{color:#ddba83;font:750 12px ui-monospace,Consolas,monospace;letter-spacing:.13em}.details h2{color:#eee1c8;font-size:clamp(20px,3vw,30px);margin:9px 0;overflow-wrap:anywhere}.stage{color:#d8c5a6;font-size:14px;min-height:40px}.clock{color:#e8cb93;font:700 18px ui-monospace,Consolas,monospace;margin:10px 0 15px}.clock small{color:#b8a48a;font-size:10px;letter-spacing:.12em;margin-right:8px}.checks{display:flex;flex-wrap:wrap;gap:7px}.check{border:1px solid rgba(202,166,107,.26);padding:5px 7px;color:#ad9d87;font:700 10px ui-monospace,Consolas,monospace;letter-spacing:.04em}.check.done{border-color:#c4a16b;color:#efd5a8;background:rgba(105,78,42,.32)}
.foot{position:absolute;bottom:10px;left:18px;color:#ad9b85;font:10px ui-monospace,Consolas,monospace;letter-spacing:.04em}
@keyframes orbit{to{transform:rotate(360deg)}}@media(prefers-reduced-motion:reduce){.dial:before{animation:none}}@media(max-width:620px){.main{gap:18px;padding:45px 16px 26px}.dial{width:min(39vw,175px)}.details{min-width:0}.foot{font-size:8px}}
</style></head><body><div class="shell"><div class="overline">◈ TALOS / DOMAIN ASSESSMENT</div><div class="main"><div class="dial"><div class="track" id="track" style="--progress:__INITIAL__%"></div><div class="number"><span id="number">__INITIAL__</span><small>%</small></div></div><div class="details"><div class="state" id="state">__STATE__</div><h2>__DOMAIN__</h2><div class="stage">__STAGE__</div><div class="clock"><small>ELAPSED</small><span id="clock">00:00</span></div><div class="checks">__CHECKS__</div></div></div><div class="foot">PROGRESS = COMPLETED SOURCE STAGES · PROVIDER SCORE SHOWN BELOW</div></div>
<script>
const startSeconds=__ELAPSED__,complete=__COMPLETE__,started=performance.now(),initial=__INITIAL__,target=__PERCENT__;
const clock=document.getElementById('clock');function tick(){let s=Math.floor(startSeconds+(complete?0:(performance.now()-started)/1000));clock.textContent=String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0')}tick();if(!complete)setInterval(tick,250);
const value=document.getElementById('number'),ring=document.getElementById('track');function animate(now){let fraction=Math.min(1,(now-started)/650),shown=Math.round(initial+(target-initial)*fraction);value.textContent=shown;ring.style.setProperty('--progress',shown+'%');if(fraction<1)requestAnimationFrame(animate);else if(complete)document.getElementById('state').textContent='SCAN FINISHED'}requestAnimationFrame(animate);
</script></body></html>'''.replace("__INITIAL__", str(previous)).replace("__PERCENT__", str(percent)).replace("__DOMAIN__", target).replace("__STATE__", state).replace("__STAGE__", label).replace("__CHECKS__", checks).replace("__ELAPSED__", json.dumps(elapsed)).replace("__COMPLETE__", "true" if complete else "false")
