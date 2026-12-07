#!/usr/bin/env python3
"""URnetwork clean residential exit hunter (v3, instant-verdict pipeline).

Free plan holds only 1 active proxy, so draws are serial. The pipeline is
built so a verdict lands seconds after an exit IP appears:
  - first exit test fires ~1s after create (8s timeout);
  - a persistent bad-exit cache rejects repeat junk after that one test;
  - fast judging (ipapi.is + ip-api, parallel) overlaps the stability
    tests instead of waiting for them;
  - the slow fraud-score page is fetched only for candidates that pass
    every fast gate.

A keeper must show positive residential evidence (known residential brand
or registry ISP classification), no datacenter/hosting flags, no denylist
hit, fraud score <= 10 when measurable. Keepers are re-verified after a
10-minute window, then held and monitored every 15 minutes; on loss the
hunt resumes automatically.

Files (same dir): apikey.txt, state.json, result.json, ledger.tsv,
stdout -> hunter.log
"""
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BASE = os.path.dirname(os.path.abspath(__file__))
API = "https://api.bringyour.com"
KEY = open(os.path.join(BASE, "apikey.txt")).read().strip()
STATE_F = os.path.join(BASE, "state.json")
RESULT_F = os.path.join(BASE, "result.json")
LEDGER_F = os.path.join(BASE, "ledger.tsv")

DENY_ISP = [
    "amazon", "aws", "google", "microsoft", "azure", "digitalocean",
    "linode", "akamai", "vultr", "oracle", "hetzner", "ovh", "gocodeit",
    "3xk", "atlas", "hostpapa", "choopa", "contabo", "datacamp", "m247",
    "psychz", "quadranet", "hosting", "data center", "datacenter",
    "cloud", "server", "colo", "leaseweb", "gcore", "ip volume",
    "internet vikings", "bright data", "oxylabs", "iproyal",
    "smartproxy", "soax", "webshare", "proxy",
]
GOOD_ISP_HINTS = [
    "at&t", "comcast", "xfinity", "spectrum", "charter", "verizon",
    "cox", "frontier", "centurylink", "lumen", "optimum", "altice",
    "mediacom", "windstream", "consolidated", "asahi", "so-net",
    "sony network", "ntt", "ocn", "biglobe", "softbank", "kddi",
    "jcom", "itscom", "plala", "au one", "ntt resonant", "rakuten",
    "t-mobile", "google fiber", "altafiber", "cable one", "sparklight",
    "wideopenwest", "hawaiian",
    "korea telecom", "kt corporation", "sk broadband", "skbroadband",
    "lg u+", "lg hellovision", "hellovision", "skylife", "hcn",
]


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def ledger(*cols):
    with open(LEDGER_F, "a") as f:
        f.write("\t".join(str(c) for c in (time.strftime("%Y-%m-%d %H:%M:%S"),) + cols) + "\n")


def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        API + path, data=data, method=method,
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + KEY})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read() or b"{}")
        except Exception:
            return {"error": {"message": "http %d" % e.code}}
    except Exception as e:
        return {"error": {"message": "net: %s" % e}}


def http_get_json(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception:
        return None


def load_state():
    try:
        s = json.load(open(STATE_F))
    except Exception:
        s = {}
    s.setdefault("draws", 0)
    s.setdefault("kept", 0)
    s.setdefault("lost", 0)
    s.setdefault("draws_by_loc", {})
    s.setdefault("bad_ips", {})
    s.setdefault("started", time.strftime("%Y-%m-%d %H:%M:%S"))
    return s


def save_state(s):
    json.dump(s, open(STATE_F, "w"), ensure_ascii=False, indent=1)


def list_proxy_ids():
    d = api("GET", "/network/proxies")
    out = []
    for item in d.get("clients", []) or []:
        pc = item.get("proxy_client") or item
        cid = item.get("client_id") or pc.get("client_id")
        if cid:
            out.append(cid)
    return out


def remove_client(cid):
    return api("POST", "/network/remove-client", {"client_id": cid})


def cleanup_orphans():
    for cid in list_proxy_ids():
        remove_client(cid)
        log("cleaned leftover proxy %s" % cid)
        time.sleep(1)


def create_proxy(location_id):
    body = {"proxy_config": {"initial_device_state": {"location": {
        "connect_location_id": {"location_id": location_id}}}}}
    return api("POST", "/network/auth-client", body)


def one_exit_test(pc, timeout=8):
    r = subprocess.run(
        ["curl", "-s", "-m", str(timeout), "--proxy",
         "http://%s:%s" % (pc["proxy_host"], pc["http_proxy_port"]),
         "--proxy-user", pc["auth_token"] + ":", "https://api.ipify.org"],
        capture_output=True, text=True)
    ip = r.stdout.strip()
    return ip if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip or "") else ""


def judge_fast(ip):
    """Fast gates only: ipapi.is + ip-api in parallel (~1-3s)."""
    info = {"ip": ip}

    def from_ipapi_is(_):
        a = http_get_json("https://api.ipapi.is/?q=" + ip)
        if not a:
            return
        info["is_datacenter"] = bool(a.get("is_datacenter"))
        info["is_proxy"] = bool(a.get("is_proxy"))
        info["is_vpn"] = bool(a.get("is_vpn"))
        comp = a.get("company")
        asn = a.get("asn")
        if isinstance(comp, str):
            info["isp"] = comp
            comp = {}
        if not isinstance(comp, dict):
            comp = {}
        if not isinstance(asn, dict):
            asn = {}
        info["company_type"] = comp.get("type")
        info["isp"] = info.get("isp") or comp.get("name") or asn.get("org") or ""
        loc = a.get("location")
        if not isinstance(loc, dict):
            loc = {}
        info["where"] = "%s/%s" % (loc.get("country", ""), loc.get("city", ""))

    def from_ip_api(_):
        b = http_get_json(
            "http://ip-api.com/json/%s?fields=status,isp,org,hosting,proxy,mobile" % ip)
        if b and b.get("status") == "success":
            info["hosting_flag"] = bool(b.get("hosting"))
            info["proxy_flag"] = bool(b.get("proxy"))
            if not info.get("isp"):
                info["isp"] = b.get("isp") or b.get("org") or ""

    with ThreadPoolExecutor(max_workers=2) as ex:
        list(ex.map(lambda f: f(None), [from_ipapi_is, from_ip_api]))
    isp_l = (info.get("isp") or "").lower()
    info["deny_hit"] = next((w for w in DENY_ISP if w in isp_l), "")
    info["good_hint"] = any(h in isp_l for h in GOOD_ISP_HINTS)
    return info


def fraud_score(ip):
    r = subprocess.run(
        ["curl", "-s", "-m", "15", "-A",
         "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
         "https://scamalytics.com/ip/" + ip], capture_output=True, text=True)
    m = re.search(r"Fraud Score[^0-9]{0,60}?(\d{1,3})\b", r.stdout or "")
    return int(m.group(1)) if m else None


def fast_verdict(info):
    if info.get("is_datacenter") or info.get("hosting_flag"):
        return False, "datacenter"
    if info.get("deny_hit"):
        return False, "deny-isp:%s" % info["deny_hit"]
    if (info.get("proxy_flag") or info.get("is_proxy")) and not info.get("good_hint"):
        return False, "proxy-flagged"
    if not info.get("good_hint") and info.get("company_type") != "isp":
        return False, "unproven-isp:%s/%s" % (info.get("isp"), info.get("company_type"))
    return True, "ok"


def get_locations():
    d = api("GET", "/network/provider-locations")
    want = {}
    for loc in d.get("locations", []) or []:
        name = loc.get("name") or loc.get("country") or ""
        if name in ("South Korea",):
            want[name] = loc["location_id"]
    return want


def hunt_cycle(state, loc_name, loc_id):
    d = create_proxy(loc_id)
    if d.get("error"):
        msg = (d["error"] or {}).get("message", "") if isinstance(d.get("error"), dict) else str(d.get("error"))
        log("create failed (%s): %s" % (loc_name, msg))
        if "limit" in msg.lower():
            cleanup_orphans()
            time.sleep(10)
        else:
            time.sleep(30)
        return None
    pc = d.get("proxy_config_result") or {}
    cid = d.get("client_id")
    state["draws"] += 1
    state["draws_by_loc"][loc_name] = state["draws_by_loc"].get(loc_name, 0) + 1
    n = state["draws"]
    t0 = time.time()
    time.sleep(1)
    ip = one_exit_test(pc)
    if not ip:
        time.sleep(2)
        ip = one_exit_test(pc)
    if not ip:
        log("draw #%d %s: dead (no exit) [%.0fs]" % (n, loc_name, time.time() - t0))
        ledger("dead", loc_name, cid)
        remove_client(cid)
        save_state(state)
        return None
    if ip in state["bad_ips"]:
        log("draw #%d %s: known-bad %s (%s), instant drop [%.0fs]" % (
            n, loc_name, ip, state["bad_ips"][ip], time.time() - t0))
        ledger("cached-drop", loc_name, ip, state["bad_ips"][ip])
        remove_client(cid)
        save_state(state)
        return None
    # overlap: fast judging runs while the two stability tests run
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_info = ex.submit(judge_fast, ip)
        f_t2 = ex.submit(one_exit_test, pc)
        f_t3 = ex.submit(one_exit_test, pc)
        info = f_info.result()
        more = [f_t2.result(), f_t3.result()]
    seen = {ip} | set(x for x in more if x)
    if len(seen) > 1:
        log("draw #%d %s: rotating %s [%.0fs]" % (n, loc_name, [ip] + more, time.time() - t0))
        ledger("rotating", loc_name, ip)
        for x in seen:
            state["bad_ips"][x] = "rotating"
        remove_client(cid)
        save_state(state)
        return None
    ok, why = fast_verdict(info)
    if not ok:
        log("draw #%d %s: exit %s isp=%s -> drop (%s) [%.0fs]" % (
            n, loc_name, ip, info.get("isp"), why, time.time() - t0))
        ledger("drop", loc_name, ip, info.get("isp", ""), "", why)
        state["bad_ips"][ip] = why
        remove_client(cid)
        save_state(state)
        return None
    # passed every fast gate: only now pay for the slow fraud check
    info["fraud"] = fraud_score(ip)
    if info["fraud"] is not None and info["fraud"] > 10:
        log("draw #%d %s: exit %s isp=%s -> drop (fraud:%s) [%.0fs]" % (
            n, loc_name, ip, info.get("isp"), info["fraud"], time.time() - t0))
        ledger("drop", loc_name, ip, info.get("isp", ""), info["fraud"], "fraud")
        state["bad_ips"][ip] = "fraud:%s" % info["fraud"]
        remove_client(cid)
        save_state(state)
        return None
    log("draw #%d %s: exit %s isp=%s fraud=%s -> KEEPER candidate [%.0fs]" % (
        n, loc_name, ip, info.get("isp"), info.get("fraud"), time.time() - t0))
    ledger("keeper", loc_name, ip, info.get("isp", ""), info.get("fraud"), "ok")
    keeper = {"status": "verifying", "country": loc_name, "exit_ip": ip,
              "isp": info.get("isp"), "fraud": info.get("fraud"),
              "where": info.get("where"), "client_id": cid,
              "http_proxy_url": pc.get("http_proxy_url"),
              "https_proxy_url": pc.get("https_proxy_url"),
              "proxy_host": pc.get("proxy_host"),
              "http_proxy_port": pc.get("http_proxy_port"),
              "auth_token": pc.get("auth_token"),
              "found_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    json.dump(keeper, open(RESULT_F, "w"), ensure_ascii=False, indent=1)
    save_state(state)
    # spread verification: test mid-window and at the end; an exit that
    # flaps between providers (seen 2026-12-07) must fail here, not later
    for wait_s in (300, 300):
        time.sleep(wait_s)
        mid = [one_exit_test(pc), one_exit_test(pc)]
        if set(x for x in mid if x) != {ip}:
            log("keeper candidate flapped during verify: %s -> %s" % (ip, mid))
            ledger("verify-fail", loc_name, ip, ",".join(mid))
            state["bad_ips"][ip] = "verify-flapped"
            save_state(state)
            try:
                os.remove(RESULT_F)
            except OSError:
                pass
            remove_client(cid)
            return None
    keeper["status"] = "held"
    keeper["verified_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    json.dump(keeper, open(RESULT_F, "w"), ensure_ascii=False, indent=1)
    state["kept"] += 1
    save_state(state)
    log("keeper HELD: %s %s (%s)" % (loc_name, ip, info.get("isp")))
    ledger("held", loc_name, ip, info.get("isp", ""), info.get("fraud"))
    deploy_relay()
    return keeper


RELAY_DIR = os.path.join(BASE, "relay")
RELAY_AUTH = os.path.join(BASE, "relay_auth.txt")


def deploy_relay():
    """Point the fixed public relay (ur-relay.service, SOCKS5 :18890) at the
    current keeper so the user's Surge line never has to change when the
    URnetwork exit rotates. Best-effort: logs and never raises."""
    try:
        res = json.load(open(RESULT_F))
        url = res.get("https_proxy_url")
        if res.get("status") not in ("held", "verifying") or not url:
            return
        u = urllib.parse.urlparse(url)
        user, pw = open(RELAY_AUTH).read().strip().split(":", 1)
        cfg = {"log": {"level": "warn"},
               "inbounds": [{"type": "socks", "tag": "in", "listen": "0.0.0.0",
                             "listen_port": 18890,
                             "users": [{"username": user, "password": pw}]}],
               "outbounds": [{"type": "http", "tag": "ur", "server": u.hostname,
                              "server_port": u.port,
                              "tls": {"enabled": True, "server_name": u.hostname}}],
               "route": {"final": "ur"}}
        os.makedirs(RELAY_DIR, exist_ok=True)
        tmp = os.path.join(RELAY_DIR, "config.json.tmp")
        json.dump(cfg, open(tmp, "w"), indent=1)
        os.replace(tmp, os.path.join(RELAY_DIR, "config.json"))
        # the live relay runs on the HK box (WAWO, Alpine/OpenRC); push the
        # new config over a dedicated key and restart the service there
        key = os.path.join(BASE, "relay_key")
        dest = "root@2.27.133.121"
        r = subprocess.run(["scp", "-i", key, "-P", "22922",
                            "-o", "StrictHostKeyChecking=accept-new",
                            "-o", "ConnectTimeout=10",
                            os.path.join(RELAY_DIR, "config.json"),
                            dest + ":/root/ur-relay/config.json"],
                           capture_output=True, text=True, timeout=40)
        if r.returncode == 0:
            r = subprocess.run(["ssh", "-i", key, "-p", "22922",
                                "-o", "StrictHostKeyChecking=accept-new",
                                "-o", "ConnectTimeout=10", dest,
                                "rc-service ur-relay restart"],
                               capture_output=True, text=True, timeout=40)
        log("relay repointed (HK) -> %s:%s (rc=%s)" % (u.hostname, u.port, r.returncode))
    except Exception as e:
        log("relay deploy failed: %r" % e)


def monitor(keeper):
    pc = {"proxy_host": keeper["proxy_host"],
          "http_proxy_port": keeper["http_proxy_port"],
          "auth_token": keeper["auth_token"]}
    strikes = 0
    while True:
        time.sleep(900)
        ips = [one_exit_test(pc), one_exit_test(pc)]
        if set(x for x in ips if x) == {keeper["exit_ip"]}:
            keeper["last_check"] = time.strftime("%Y-%m-%d %H:%M:%S")
            json.dump(keeper, open(RESULT_F, "w"), ensure_ascii=False, indent=1)
        else:
            # cumulative strikes, never reset: a flapping exit must die too
            strikes += 1
            log("keeper check strike %d: want %s got %s" % (strikes, keeper["exit_ip"], ips))
            if strikes >= 3:
                return


def main():
    state = load_state()
    locs = get_locations()
    if not locs:
        log("FATAL: no locations")
        raise SystemExit(1)
    order = [n for n in ("South Korea",) if n in locs]
    log("hunter v3 start, locations: %s, cached bad ips: %d" % (order, len(state["bad_ips"])))
    i = state["draws"]
    while True:
        try:
            keeper = json.load(open(RESULT_F))
        except Exception:
            keeper = None
        if keeper and keeper.get("status") == "held":
            deploy_relay()
            monitor(keeper)
            log("keeper LOST: %s %s" % (keeper.get("country"), keeper.get("exit_ip")))
            ledger("lost", keeper.get("country"), keeper.get("exit_ip"))
            state["lost"] += 1
            save_state(state)
            try:
                os.remove(RESULT_F)
            except OSError:
                pass
            cleanup_orphans()
        loc_name = order[i % len(order)]
        i += 1
        try:
            hunt_cycle(state, loc_name, locs[loc_name])
        except Exception as e:
            log("cycle error: %r" % e)
            time.sleep(30)
        time.sleep(3)


if __name__ == "__main__":
    main()
