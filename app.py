#!/usr/bin/env python3
"""Fission web panel: seed IPs -> reverse-lookup domains -> resolve -> more IPs.
Stdlib only. Password via env APP_PASSWORD. Port via env PORT (default 3000).
Data files live in ./data (ips.txt / domains.txt / done.txt)."""
import os, re, json, time, random, socket, hashlib, threading, ipaddress
import urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PASSWORD = os.environ.get("APP_PASSWORD", "change-me")
PORT = int(os.environ.get("PORT", "3000"))
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
os.makedirs(DATA, exist_ok=True)
IPS_F = os.path.join(DATA, "ips.txt")
DOM_F = os.path.join(DATA, "domains.txt")
DONE_F = os.path.join(DATA, "done.txt")
BATCH = 500
WORKERS = 10          # tuned for 512MB / 0.5 vCPU
DNS_WORKERS = 30
TOKEN = hashlib.sha256(("fission:" + PASSWORD).encode()).hexdigest()

SITES = [
    "https://site.ip138.com/{ip}/",
    "https://dnsdblookup.com/{ip}/",
    "https://ipchaxun.com/{ip}/",
]
UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
]
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|cn|io|xyz|top|site|online|club|vip|info|biz|me|cc|tv|gg|app|dev|cloud|live|store|shop|tech|fun|icu|pro|link|work|world|today|life|wang|ren|xin|group|company|network|systems|digital|agency|center|zone|host|website|space|press|wiki|one|two|run|pub|video|social|chat|email|solutions|services|global|international|asia|eu|us|uk|de|jp|kr|tw|hk|sg|my|id|vn|th|ph|in|br|ru|su|pw|tk|ml|ga|cf|gq|buzz|monster|best|mobi|name|aero|travel|jobs|museum|asia|tel|post|geo|kid|kids|sucks|sex|porn|adult|xxx|casino|poker|bet|games|game|guru|expert|ninja|rocks|band|sale|cheap|discount|free|plus|now|today|date|loan|money|finance|capital|fund|investments|trading|exchange|market|markets|broker|forex|crypto|bitcoin|gold|diamonds|jewelry|fashion|style|beauty|health|care|clinic|dental|doctor|hospital|pharmacy|fitness|yoga|diet|food|recipes|kitchen|restaurant|cafe|coffee|pizza|beer|wine|bar|pub|club|party|events|tickets|travel|tours|vacations|flights|hotels|holiday|rentals|apartments|homes|house|land|estate|properties|property|realty|mortgage|loans|insurance|legal|lawyer|attorney|consulting|management|marketing|media|news|press|blog|blogs|forum|forums|community|social|network|dating|singles|love|sexy|girls|boys|men|women|baby|kids|toys|pets|dog|cat|fish|horse|farm|garden|flowers|florist|gifts|gift|shop|store|shopping|sale|deals|coupons|discount|cheap|bargains|outlet|auction|bid|buy|sell|trade|market|store|shop)\b", re.I)
SKIP_SUFFIX = ("ip138.com", "dnsdblookup.com", "ipchaxun.com", "google.com",
               "baidu.com", "cloudflare.com", "w3.org", "schema.org")


# Cloudflare official IPv4 ranges (cloudflare.com/ips) — excluded from results
CF_RANGES = [ipaddress.ip_network(c) for c in [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]]

def is_cf(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in CF_RANGES)

state = {"running": False, "log": [], "started": None, "round": 0}
lock = threading.Lock()

def log(msg):
    line = time.strftime("%H:%M:%S ") + msg
    with lock:
        state["log"].append(line)
        state["log"] = state["log"][-200:]
    print(line, flush=True)

def read_set(path):
    if not os.path.exists(path):
        return set()
    return {l.strip() for l in open(path, encoding="utf-8", errors="ignore") if l.strip()}

def write_set(path, s):
    with open(path, "w", encoding="utf-8") as f:
        for x in sorted(s):
            f.write(x + "\n")

def fetch_domains(ip):
    """Return (domains, definitive). Definitive = a site answered 200."""
    sites = SITES[:]
    random.shuffle(sites)
    definitive = False
    for tpl in sites:
        try:
            req = urllib.request.Request(
                tpl.format(ip=ip),
                headers={"User-Agent": random.choice(UAS), "Accept": "*/*"})
            with urllib.request.urlopen(req, timeout=10) as r:
                if r.status != 200:
                    continue
                html = r.read().decode("utf-8", "ignore")
            definitive = True
            found = set()
            for m in DOMAIN_RE.finditer(html):
                d = m.group(0).lower().strip(".")
                if d.endswith(SKIP_SUFFIX):
                    continue
                if re.fullmatch(r"[\d.]+", d):
                    continue
                found.add(d)
            if found:
                return found, True
        except Exception:
            continue
    return set(), definitive

def resolve(domain):
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        return {i[4][0] for i in infos}
    except Exception:
        return set()

def run_round():
    with lock:
        if state["running"]:
            return
        state["running"] = True
        state["started"] = time.time()
        state["round"] += 1
        rnd = state["round"]
    try:
        ips = read_set(IPS_F)
        done = read_set(DONE_F)
        batch = [ip for ip in sorted(ips) if ip not in done][:BATCH]
        log(f"round {rnd}: IPs {len(ips)}, done {len(done)}, this batch {len(batch)}")
        if batch:
            new_domains = set()
            definitive, failed = [], []
            with ThreadPoolExecutor(max_workers=WORKERS) as ex:
                for ip, (doms, ok) in zip(batch, ex.map(fetch_domains, batch)):
                    new_domains |= doms
                    (definitive if ok else failed).append(ip)
            domains = read_set(DOM_F) | new_domains
            write_set(DOM_F, domains)
            write_set(DONE_F, done | set(definitive))
            log(f"IP->domains done: +{len(new_domains)} new, total {len(domains)}; "
                f"definitive {len(definitive)}, failed(will retry) {len(failed)}")
        else:
            log("all IPs already fetched; resolving domains only. Reset done to re-scan.")
        domains = read_set(DOM_F)
        if domains:
            found_ips = set()
            with ThreadPoolExecutor(max_workers=DNS_WORKERS) as ex:
                for s in ex.map(resolve, sorted(domains)):
                    found_ips |= s
            public = set()
            for ip in found_ips:
                try:
                    if ipaddress.ip_address(ip).is_global and not is_cf(ip):
                        public.add(ip)
                except ValueError:
                    pass
            before = len(read_set(IPS_F))
            merged = read_set(IPS_F) | public
            write_set(IPS_F, merged)
            log(f"domains->IPs done: resolved {len(public)} public IPs, "
                f"total {len(merged)} (+{len(merged) - before})")
        log(f"round {rnd} finished")
    except Exception as e:
        log(f"round {rnd} error: {e}")
    finally:
        with lock:
            state["running"] = False

PAGE = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Fission 滚IP</title>
<style>
body{font-family:system-ui,sans-serif;max-width:760px;margin:24px auto;padding:0 16px;line-height:1.6}
.card{border:1px solid #ddd;border-radius:12px;padding:16px;margin:14px 0}
button{padding:8px 18px;border-radius:8px;border:0;background:#111;color:#fff;cursor:pointer}
button:disabled{background:#999}
textarea{width:100%;height:90px;box-sizing:border-box}
pre{background:#111;color:#9f9;padding:12px;border-radius:8px;height:220px;overflow:auto;font-size:12px}
.num{font-size:28px;font-weight:700}
.row{display:flex;gap:24px;flex-wrap:wrap}
a{color:#06c}
</style></head><body>
<h2>Fission 滚 IP</h2>
<div class="card"><div class="row">
<div><div class="num" id="nips">-</div>IP 总数</div>
<div><div class="num" id="ndom">-</div>域名总数</div>
<div><div class="num" id="ndone">-</div>已反查</div>
<div><div class="num" id="nleft">-</div>待反查</div>
</div><p id="status">-</p>
<button id="run" onclick="run()">开始滚一轮（最多500个）</button>
&nbsp;<a href="/download/ips.txt">下载 IP 名单</a>
&nbsp;<a href="/download/domains.txt">下载域名名单</a>
&nbsp;<a href="#" onclick="purgeCf();return false">踢掉 CF 官方 IP</a>
&nbsp;<a href="#" onclick="resetDone();return false">重置已查标记</a>
&nbsp;<a href="#" onclick="resetAll();return false" style="color:#c00">清空重来</a>
&nbsp;<a href="/logout">退出</a></div>
<div class="card"><b>加种子 IP</b>（一行一个，或空格/逗号分隔）
<textarea id="seeds" placeholder="120.240.179.158"></textarea>
<button onclick="addSeeds()">添加</button> <span id="seedmsg"></span></div>
<div class="card"><b>日志</b><pre id="log"></pre></div>
<script>
async function refresh(){
  const s=await (await fetch('/api/status')).json();
  nips.textContent=s.ips; ndom.textContent=s.domains;
  ndone.textContent=s.done; nleft.textContent=s.left;
  status.textContent=s.running?('正在滚… 第'+s.round+'轮'):'空闲';
  document.getElementById('run').disabled=s.running;
  log.textContent=s.log.join('\\n'); log.scrollTop=log.scrollHeight;
}
async function run(){await fetch('/api/run',{method:'POST'});refresh();}
async function addSeeds(){
  const r=await (await fetch('/api/seeds',{method:'POST',body:seeds.value})).json();
  seedmsg.textContent='已添加 '+r.added+' 个，总数 '+r.total; seeds.value=''; refresh();
}
async function purgeCf(){
  if(!confirm('把名单里的 CF 官方 IP 全部踢掉？之后新滚出来的也会自动过滤。'))return;
  const r=await (await fetch('/api/purge-cf',{method:'POST'})).json();
  alert('踢掉 '+r.removed+' 个，还剩 '+r.left+' 个'); refresh();
}
async function resetAll(){
  if(!confirm('IP、域名、已查标记全部清空，从种子重新开始？'))return;
  const r=await fetch('/api/reset-all',{method:'POST'});
  if(r.status===409){alert('正在滚，等这轮滚完再清');return;}
  refresh();
}
async function resetDone(){
  if(!confirm('清空已反查标记？下一轮会从头反查。'))return;
  await fetch('/api/reset-done',{method:'POST'}); refresh();
}
refresh(); setInterval(refresh,3000);
</script></body></html>"""

LOGIN = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>登录</title>
<style>body{font-family:system-ui,sans-serif;max-width:340px;margin:80px auto;padding:0 16px}
input,button{width:100%;padding:10px;margin:6px 0;box-sizing:border-box;border-radius:8px}
button{background:#111;color:#fff;border:0}</style></head><body>
<h2>Fission 滚 IP</h2>
<form method="post" action="/login">
<input type="password" name="password" placeholder="密码" autofocus>
<button>登录</button></form></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def authed(self):
        return f"auth={TOKEN}" in (self.headers.get("Cookie") or "")

    def send_body(self, body, ctype="text/html; charset=utf-8", code=200, extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/logout":
            self.send_body("", code=302, extra={
                "Location": "/", "Set-Cookie": "auth=; Path=/; Max-Age=0"})
            return
        if not self.authed():
            self.send_body(LOGIN)
            return
        if self.path == "/":
            self.send_body(PAGE)
        elif self.path == "/api/status":
            ips, doms, done = read_set(IPS_F), read_set(DOM_F), read_set(DONE_F)
            with lock:
                payload = {"ips": len(ips), "domains": len(doms), "done": len(done),
                           "left": len([i for i in ips if i not in done]),
                           "running": state["running"], "round": state["round"],
                           "log": state["log"][-60:]}
            self.send_body(json.dumps(payload), "application/json")
        elif self.path in ("/download/ips.txt", "/download/domains.txt"):
            path = IPS_F if "ips" in self.path else DOM_F
            name = os.path.basename(path)
            body = open(path, "rb").read() if os.path.exists(path) else b""
            self.send_body(body, "text/plain; charset=utf-8", extra={
                "Content-Disposition": f'attachment; filename="{name}"'})
        else:
            self.send_body("not found", code=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "ignore") if length else ""
        if self.path == "/login":
            pw = urllib.parse.parse_qs(body).get("password", [""])[0]
            if pw == PASSWORD:
                self.send_body("", code=302, extra={
                    "Location": "/",
                    "Set-Cookie": f"auth={TOKEN}; Path=/; HttpOnly; Max-Age=2592000"})
            else:
                self.send_body(LOGIN + "<p style='text-align:center;color:red'>密码不对</p>")
            return
        if not self.authed():
            self.send_body("unauthorized", code=401)
            return
        if self.path == "/api/run":
            threading.Thread(target=run_round, daemon=True).start()
            self.send_body('{"ok":true}', "application/json")
        elif self.path == "/api/seeds":
            found = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body))
            valid = set()
            for ip in found:
                try:
                    if ipaddress.ip_address(ip).is_global:
                        valid.add(ip)
                except ValueError:
                    pass
            ips = read_set(IPS_F)
            added = len(valid - ips)
            write_set(IPS_F, ips | valid)
            self.send_body(json.dumps({"added": added, "total": len(ips | valid)}),
                           "application/json")
        elif self.path == "/api/purge-cf":
            ips = read_set(IPS_F)
            kept = {ip for ip in ips if not is_cf(ip)}
            write_set(IPS_F, kept)
            write_set(DONE_F, {ip for ip in read_set(DONE_F) if not is_cf(ip)})
            log(f"purged {len(ips) - len(kept)} CF official IPs, {len(kept)} left")
            self.send_body(json.dumps({"removed": len(ips) - len(kept),
                                       "left": len(kept)}), "application/json")
        elif self.path == "/api/reset-all":
            if state["running"]:
                self.send_body('{"error":"running"}', "application/json", code=409)
                return
            for p in (IPS_F, DOM_F, DONE_F):
                write_set(p, set())
            log("all data cleared")
            self.send_body('{"ok":true}', "application/json")
        elif self.path == "/api/reset-done":
            write_set(DONE_F, set())
            log("done marks reset")
            self.send_body('{"ok":true}', "application/json")
        else:
            self.send_body("not found", code=404)

if __name__ == "__main__":
    if PASSWORD == "change-me":
        print("WARNING: APP_PASSWORD not set, using default 'change-me'", flush=True)
    print(f"listening on 0.0.0.0:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
