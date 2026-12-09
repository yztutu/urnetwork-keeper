# urnetwork-keeper

<!-- UR-LINE-START -->
## 当前可用线路（自动更新，复制第一行即可）

```
UR-韩国家宽 = https, 06h5hr3q6vk3oce8a9obrua40t95a00bop5ihi77hcut968tu12tbn1j0k.by-us-fmt-5-edge-1.bringyour.com, 7173
```

出口 IP：125.136.67.224（Korea Telecom，欺诈分 4） · 落地时间（北京）：2026-12-09 12:00:31
<!-- UR-LINE-END -->


Automated clean-residential-exit keeper for URnetwork (BringYour, ur.io) free plan.

## What it does

`hunter.py` runs 24/7 on a small always-on server and:

1. Draws hosted proxies in South Korea via the URnetwork API (free plan
   holds only 1 active proxy, so draws are serial).
2. Judges each exit in seconds: residential evidence required (known
   residential ISP brand or registry ISP classification), no
   datacenter/hosting flags, fraud score <= 10 when measurable. Junk IPs
   are cached so repeats are rejected after a single test.
3. A candidate must pass exit tests spread across a 10-minute window
   before it is held (flapping exits fail here, not later).
4. Held keepers are monitored every 15 minutes with cumulative strikes;
   3 strikes = lost, and the hunt resumes automatically.

## The fixed relay (why the user never edits Surge again)

URnetwork hosted-proxy URLs change every time the exit rotates, which
used to mean editing the Surge line by hand each time. Instead, a second
sing-box instance (`ur-relay.service`) exposes ONE fixed SOCKS5 endpoint
(public port 18890, username/password auth). Its outbound points at the
current keeper's HTTPS proxy URL. Whenever a new keeper is held,
`deploy_relay()` in the hunter regenerates the relay config and restarts
the service. The client line is therefore permanent:

    UR-KR = socks5, <relay-host>, 18890, <user>, <password>

## Files

- `hunter.py` — the hunter/monitor/relay-deployer (single file, stdlib only)
- `ur-relay.service` — systemd unit for the fixed relay
- Secrets are NOT in this repo: `apikey.txt` (URnetwork API key) and
  `relay_auth.txt` (`user:password` for the SOCKS5 endpoint) live only on
  the server, next to the script. Runtime state (`state.json`,
  `result.json`, `ledger.tsv`) is likewise server-local.

## Run

    cp hunter.py /root/tools/urnetwork/ && cd /root/tools/urnetwork
    echo <api-key> > apikey.txt && chmod 600 apikey.txt
    echo "user:<strong-password>" > relay_auth.txt && chmod 600 relay_auth.txt
    nohup python3 hunter.py >> hunter.log 2>&1 &
    cp ur-relay.service /etc/systemd/system/ && systemctl enable --now ur-relay

## 当前可用线路

`current-line.txt` 由程序每 5 分钟自动维护：里面第一行就是当前能用的 Surge 线路，出口一换它自己更新，复制粘贴即可。

注：中转方案（ur-relay）已于 2026-12-07 停用，太绕太慢；现在只发直连行。
