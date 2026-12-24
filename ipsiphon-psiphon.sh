#!/bin/bash
# psiphon-exits.sh (XRay One: ipsiphon-psiphon.sh) — multi-country Psiphon exits as local SOCKS5 ports (panel-agnostic)
# Usage:
#   bash psiphon-exits.sh install            # default: ca fi ro it sg jp on 40101-40106
#   bash psiphon-exits.sh install us:40107 de:40108   # custom country:port list
#   bash psiphon-exits.sh status             # show each exit: up/down + exit IP country
#   bash psiphon-exits.sh monitor [port]     # web status page (default port 2702, password protected)
#   bash psiphon-exits.sh xui-dns [off]      # 3x-ui: send UDP DNS of exit routes via TCP through the exit
#   bash psiphon-exits.sh uninstall          # remove everything this script installed
# Each exit: systemd unit psiphon-exit-<cc>, SOCKS5 on 127.0.0.1 only, remote DNS (use socks5h),
# pinned EgressRegion, TLS-OSSH/OSSH/SSH only, MemoryMax 60M, low priority. Watchdog every 3 min.
set -e
DIR=/opt/psiphon-exits
BIN=$DIR/psiphon-tunnel-core
BIN_URL=https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/master/linux/psiphon-tunnel-core-x86_64
LIST=$DIR/exits.list
DEFAULT="ca:40101 fi:40102 ro:40103 it:40104 sg:40105 jp:40106"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
case "${1:-}" in install) [ "$(uname -m)" = x86_64 ] || { echo "psiphon-tunnel-core is published for x86_64 only (this server: $(uname -m))"; exit 1; } ;; esac

install_exits() {
  local exits="${*:-$DEFAULT}"
  command -v curl >/dev/null || apt-get install -y curl
  mkdir -p $DIR
  if [ ! -x $BIN ]; then
    echo "downloading psiphon-tunnel-core..."
    curl -fsSL -o $BIN "$BIN_URL"; chmod +x $BIN
  fi
  : > $LIST
  for e in $exits; do
    cc=${e%%:*}; port=${e##*:}; CC=${cc^^}
    if ss -tln | grep -q "127.0.0.1:$port " && ! systemctl is-active -q psiphon-exit-$cc; then
      echo "port $port busy, skipping $cc"; continue; fi
    mkdir -p $DIR/$cc
    cat > $DIR/$cc/psiphon.config <<EOF
{
 "LocalSocksProxyPort": $port,
 "LocalHttpProxyPort": 0,
 "EgressRegion": "$CC",
 "PropagationChannelId": "FFFFFFFFFFFFFFFF",
 "SponsorId": "FFFFFFFFFFFFFFFF",
 "RemoteServerListDownloadFilename": "remote_server_list",
 "RemoteServerListSignaturePublicKey": "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
 "RemoteServerListUrl": "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed",
 "UseIndistinguishableTLS": true,
 "DataRootDirectory": "$DIR/$cc",
 "ListenInterface": "lo",
 "LimitTunnelProtocols": ["TLS-OSSH", "OSSH", "SSH"]
}
EOF
    cat > /etc/systemd/system/psiphon-exit-$cc.service <<EOF
[Unit]
Description=Psiphon exit $CC (SOCKS5 127.0.0.1:$port)
After=network-online.target
Wants=network-online.target
[Service]
WorkingDirectory=$DIR/$cc
ExecStart=$BIN -config $DIR/$cc/psiphon.config
Restart=always
RestartSec=5
MemoryMax=60M
Nice=5
CPUWeight=50
[Install]
WantedBy=multi-user.target
EOF
    echo "$cc:$port" >> $LIST
  done

  cat > /usr/local/sbin/psiphon-exit-watchdog <<'EOF'
#!/bin/bash
# restart a dead exit; wipe its datastore after 3 failed checks in a row
st=/run/psiphon-watchdog; mkdir -p $st
for p in $(cat /opt/psiphon-exits/exits.list); do
 cc=${p%%:*}; port=${p##*:}; f=$st/$cc
 chk(){ [ "$(curl -s -o /dev/null -m 20 -w '%{http_code}' --socks5-hostname 127.0.0.1:$port https://www.gstatic.com/generate_204)" = 204 ]; }
 if chk || { sleep 10; chk; }; then echo 0 > $f; continue; fi
 n=$(( $(cat $f 2>/dev/null || echo 0) + 1 )); echo $n > $f
 if [ $n -ge 3 ]; then
  logger -t psiphon-watchdog "$cc failed $n checks: wiping datastore + restart"
  systemctl stop psiphon-exit-$cc; find /opt/psiphon-exits/$cc -mindepth 1 ! -name psiphon.config -exec rm -rf {} +; echo 0 > $f
 else logger -t psiphon-watchdog "$cc failed check ($n): restart"; fi
 systemctl restart psiphon-exit-$cc
done
EOF
  chmod +x /usr/local/sbin/psiphon-exit-watchdog
  cat > /etc/systemd/system/psiphon-exit-watchdog.service <<EOF
[Unit]
Description=Health check for psiphon-exit-* SOCKS exits
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/psiphon-exit-watchdog
EOF
  cat > /etc/systemd/system/psiphon-exit-watchdog.timer <<EOF
[Unit]
Description=Run psiphon exit watchdog every 3 min
[Timer]
OnBootSec=3min
OnUnitActiveSec=3min
[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  for e in $(cat $LIST); do systemctl enable -q psiphon-exit-${e%%:*}; systemctl restart psiphon-exit-${e%%:*}; done
  systemctl enable -q --now psiphon-exit-watchdog.timer
  echo "installed. waiting 30s for tunnels..."; sleep 30; status_exits
}

status_exits() {
  printf "%-4s %-6s %-6s %s\n" CC PORT STATE "EXIT (country, IP)"
  for e in $(cat $LIST 2>/dev/null); do
    cc=${e%%:*}; port=${e##*:}
    st=$(systemctl is-active psiphon-exit-$cc)
    ip=$(curl -s -m 15 --socks5-hostname 127.0.0.1:$port https://ifconfig.co/json 2>/dev/null | grep -oE '"(ip|country_iso)": *"[^"]*"' | cut -d'"' -f4 | tr '\n' ' ')
    printf "%-4s %-6s %-6s %s\n" "$cc" "$port" "$st" "${ip:-no tunnel yet}"
  done
  echo; echo "Panel outbound: SOCKS5 127.0.0.1:<port>, no auth (xray: domainStrategy AsIs, DNS goes through the exit)."
}

monitor_install() {
  local port="${1:-2702}"
  [ -f $LIST ] || { echo "install exits first"; exit 1; }
  if ss -tln | grep -q ":$port " && ! systemctl is-active -q psiphon-exits-monitor; then echo "port $port busy"; exit 1; fi
  cat > $DIR/monitor.py <<'PYEOF'
#!/usr/bin/env python3
# Psiphon exits monitor: status, port, exit IP/country and latency of each exit. stdlib only.
import base64, json, os, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR = "/opt/psiphon-exits"
ENV = DIR + "/monitor.env"
cfg = dict(l.strip().split("=", 1) for l in open(ENV) if "=" in l)
PORT = int(cfg.get("PORT", 2702)); USER = cfg["USER"]; PASS = cfg["PASS"]
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode()
NAMES = {"ca": "کانادا", "fi": "فنلاند", "ro": "رومانی", "it": "ایتالیا", "sg": "سنگاپور", "jp": "ژاپن",
         "us": "آمریکا", "de": "آلمان", "nl": "هلند", "gb": "انگلیس", "fr": "فرانسه", "at": "اتریش"}
FLAGS = lambda cc: "".join(chr(0x1F1E6 + ord(c) - 97) for c in cc)
state = {}; lock = threading.Lock()

def exits():
    try: return [l.strip().split(":") for l in open(DIR + "/exits.list") if ":" in l]
    except FileNotFoundError: return []

def curl(port, url, fmt, t=15):
    r = subprocess.run(["curl", "-s", "-m", str(t), "-o", "/dev/null" if fmt else "-", "-w", fmt or "",
                        "--socks5-hostname", f"127.0.0.1:{port}", url], capture_output=True, text=True)
    return r.stdout

def check(cc, port):
    s = state.get(cc, {"hist": [], "ip": "", "country": "", "city": "", "ipt": 0})
    svc = subprocess.run(["systemctl", "is-active", f"psiphon-exit-{cc}"], capture_output=True, text=True).stdout.strip()
    ping = None
    if svc == "active":
        out = curl(port, "https://www.gstatic.com/generate_204", "%{http_code} %{time_total}")
        try:
            code, tt = out.split()
            if code == "204": ping = int(float(tt) * 1000)
        except ValueError: pass
    if ping is not None and time.time() - s["ipt"] > 600:
        try:
            j = json.loads(curl(port, "https://ipinfo.io/json", None) or "{}")
            s.update(ip=j.get("ip", ""), country=j.get("country", ""), city=j.get("city", ""), ipt=time.time())
        except ValueError: pass
    s["hist"] = (s["hist"] + [1 if ping is not None else 0])[-60:]
    s.update(cc=cc, port=port, svc=svc, ping=ping, up=ping is not None, t=int(time.time()))
    with lock: state[cc] = s

def loop():
    while True:
        ts = [threading.Thread(target=check, args=e) for e in exits()]
        [t.start() for t in ts]; [t.join() for t in ts]
        time.sleep(60)

def snapshot():
    with lock:
        return [{k: v for k, v in state[cc].items() if k != "ipt"} | {
            "name": NAMES.get(cc, cc.upper()), "flag": FLAGS(cc),
            "uptime": round(100 * sum(state[cc]["hist"]) / len(state[cc]["hist"])) if state[cc]["hist"] else 0}
            for cc, _ in exits() if cc in state]

PAGE = """<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>وضعیت خروجی‌ها</title>
<style>
body{margin:0;font-family:Vazirmatn,Tahoma,sans-serif;background:#0f1115;color:#e6e6e6}
h1{font-size:20px;margin:20px 16px 4px}.sub{color:#8a8f98;font-size:13px;margin:0 16px 16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px;padding:0 16px 24px}
.c{background:#181b22;border:1px solid #262a33;border-radius:14px;padding:14px}
.top{display:flex;justify-content:space-between;align-items:center}
.n{font-size:17px;font-weight:600}.f{font-size:22px;margin-left:6px}
.b{font-size:12px;padding:3px 10px;border-radius:20px}.up{background:#123d24;color:#4ade80}.dn{background:#3d1212;color:#f87171}
.r{display:flex;justify-content:space-between;font-size:13px;margin-top:8px;color:#b5bac3}.r b{color:#e6e6e6;direction:ltr}
.bar{display:flex;gap:2px;margin-top:10px;height:18px}.bar i{flex:1;border-radius:2px;background:#4ade80}.bar i.x{background:#f87171}
.g{color:#4ade80}.y{color:#facc15}.o{color:#fb923c}.rd{color:#f87171}
</style></head><body><h1>وضعیت خروجی‌ها</h1><p class="sub" id="s">در حال بارگذاری…</p><div class="grid" id="g"></div>
<script>
function pc(p){return p==null?'rd':p<400?'g':p<800?'y':'o'}
async function load(){try{const d=await (await fetch('api/status')).json();
document.getElementById('s').textContent=d.filter(x=>x.up).length+' از '+d.length+' خروجی فعال · به‌روزرسانی هر ۶۰ ثانیه';
document.getElementById('g').innerHTML=d.map(x=>`<div class="c"><div class="top"><span class="n"><span class="f">${x.flag}</span>${x.name}</span>
<span class="b ${x.up?'up':'dn'}">${x.up?'فعال':'قطع'}</span></div>
<div class="r">پورت<b>127.0.0.1:${x.port}</b></div>
<div class="r">پینگ<b class="${pc(x.ping)}">${x.ping==null?'—':x.ping+' ms'}</b></div>
<div class="r">IP خروجی<b>${x.ip||'—'}</b></div>
<div class="r">موقعیت<b>${[x.city,x.country].filter(Boolean).join(', ')||'—'}</b></div>
<div class="r">آپتایم ۱ ساعت<b>${x.uptime}%</b></div>
<div class="bar">${x.hist.map(h=>`<i class="${h?'':'x'}"></i>`).join('')}</div></div>`).join('');}catch(e){}}
load();setInterval(load,30000);
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.headers.get("Authorization") != AUTH:
            self.send_response(401); self.send_header("WWW-Authenticate", 'Basic realm="exits"'); self.end_headers(); return
        if self.path.rstrip("/").endswith("api/status"):
            body, ct = json.dumps(snapshot()).encode(), "application/json"
        else:
            body, ct = PAGE.encode(), "text/html; charset=utf-8"
        self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

threading.Thread(target=loop, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
PYEOF
  if [ ! -f $DIR/monitor.env ]; then
    echo "USER=admin" > $DIR/monitor.env
    echo "PASS=$(head -c 24 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 12)" >> $DIR/monitor.env
  fi
  sed -i '/^PORT=/d' $DIR/monitor.env; echo "PORT=$port" >> $DIR/monitor.env; chmod 600 $DIR/monitor.env
  cat > /etc/systemd/system/psiphon-exits-monitor.service <<EOF
[Unit]
Description=Psiphon exits monitor page (port $port)
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 $DIR/monitor.py
Restart=always
RestartSec=5
MemoryMax=40M
Nice=10
CPUWeight=20
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload; systemctl enable -q psiphon-exits-monitor; systemctl restart psiphon-exits-monitor
  local ip; ip=$(curl -s -4 -m 5 https://api.ipify.org || hostname -I | cut -d' ' -f1)
  . $DIR/monitor.env
  echo "monitor: http://$ip:$port/   user: $USER   pass: $PASS"
  echo "(first results appear within ~1 min)"
}

xui_dns() {
  # Psiphon SOCKS has no UDP. Apps that send DNS over UDP (e.g. X1) fail on exit routes.
  # This rewrites UDP DNS to TCP DNS sent through the same exit, and blocks other UDP
  # on those routes so apps fall back to TCP fast. Works on 3x-ui (Sanaei). Idempotent.
  DB=/etc/x-ui/x-ui.db
  [ -f "$DB" ] || { echo "3x-ui not found ($DB)"; exit 1; }
  cp "$DB" "$DB.bak-$(date +%s)"
  MODE="${1:-on}" python3 - <<'PYEOF'
import json, os, sqlite3
db = sqlite3.connect('/etc/x-ui/x-ui.db')
row = db.execute("select value from settings where key='xrayTemplateConfig'").fetchone()
if not row: raise SystemExit("no xrayTemplateConfig in 3x-ui settings; open Xray settings in the panel and save once, then retry")
c = json.loads(row[0])
obs = c.setdefault('outbounds', [])
rules = c.setdefault('routing', {}).setdefault('rules', [])
# exits = socks outbounds pointing at 127.x (this script's exits)
exits = set()
for o in obs:
    if o.get('protocol') == 'socks':
        for sv in o.get('settings', {}).get('servers', []):
            if str(sv.get('address', '')).startswith('127.'): exits.add(o.get('tag'))
# drop anything added before (ruleTags must be unique or xray refuses to start)
dnstags = {'dns-' + t for t in exits}
obs[:] = [o for o in obs if not (o.get('protocol') == 'dns' and o.get('tag') in dnstags)]
rules[:] = [r for r in rules if not str(r.get('ruleTag', '')).startswith('psx-dns') and r.get('outboundTag') not in dnstags
            and not (r.get('network') == 'udp' and r.get('outboundTag') == 'blocked' and r.get('inboundTag') and
                     any(x.get('outboundTag') in exits and x.get('inboundTag') == r.get('inboundTag') for x in rules) and 'port' not in r)]
n = 0
if os.environ.get('MODE') != 'off' and exits:
    if not any(o.get('tag') == 'blocked' for o in obs):
        obs.append({"tag": "blocked", "protocol": "blackhole", "settings": {}})
    keys = ('inboundTag', 'user')
    out = []
    for r in rules:
        t = r.get('outboundTag')
        if t in exits and any(k in r for k in keys):
            m = {k: r[k] for k in keys if k in r}
            if not any(o.get('tag') == 'dns-' + t for o in obs):
                obs.append({"tag": "dns-" + t, "protocol": "dns",
                            # Xray >=25.x: rewrite* + rule action "direct" forwards ALL query types (A/AAAA too)
                            # through the exit; without it A/AAAA go to xray's built-in DNS = server resolver (leak).
                            "settings": {"network": "tcp", "address": "1.1.1.1", "port": 53,
                                         "rewriteNetwork": "tcp", "rewriteAddress": "1.1.1.1", "rewritePort": 53,
                                         "rules": [{"action": "direct"}]},
                            "streamSettings": {"sockopt": {"dialerProxy": t}}})
            out.append(dict(type="field", ruleTag="psx-dns-%s-%d-53" % (t, n), network="udp", port="53", outboundTag="dns-" + t, **m))
            out.append(dict(type="field", ruleTag="psx-dns-%s-%d-udp" % (t, n), network="udp", outboundTag="blocked", **m))
            n += 1
        out.append(r)
    rules[:] = out
db.execute("update settings set value=? where key='xrayTemplateConfig'", (json.dumps(c, indent=2),))
db.commit()
print("exit outbounds:", ", ".join(sorted(exits)) or "none", "| routes patched:", n)
if n == 0 and os.environ.get('MODE') != 'off':
    print("tip: add socks outbounds (127.0.0.1:<port>) and routing rules (inboundTag/user -> exit) first")
PYEOF
  systemctl restart x-ui && echo "x-ui restarted."
}

uninstall_exits() {
  systemctl disable -q --now psiphon-exit-watchdog.timer psiphon-exits-monitor 2>/dev/null || true
  rm -f /etc/systemd/system/psiphon-exits-monitor.service
  for u in /etc/systemd/system/psiphon-exit-*.service; do
    [ -e "$u" ] || continue; n=$(basename $u); systemctl disable -q --now $n 2>/dev/null || true; rm -f $u; done
  rm -f /etc/systemd/system/psiphon-exit-watchdog.timer /usr/local/sbin/psiphon-exit-watchdog
  rm -rf $DIR /run/psiphon-watchdog
  systemctl daemon-reload; echo "removed."
}

case "$1" in
  install) shift; install_exits "$@";;
  status) status_exits;;
  monitor) shift; monitor_install "$@";;
  xui-dns) shift; xui_dns "$@";;
  uninstall) uninstall_exits;;
  *) sed -n 2,11p "$0";;
esac
