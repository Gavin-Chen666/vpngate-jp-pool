#!/usr/bin/env python3
"""Generate a Japan VPN Gate OpenVPN pool in Mihomo proxy-provider format.

Independent implementation: reads the public VPN Gate CSV list, keeps
TCP nodes in Japan, drops the public relay segment, checks IP type via
ip-api batch, TCP-probes candidates, and writes the best pool.
"""
import base64
import csv
import io
import json
import re
import socket
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor

APIS = ("https://www.vpngate.net/api/iphone/", "https://www.vpngate.jp/api/iphone/")
MIRROR = "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv"
OUT = sys.argv[1] if len(sys.argv) > 1 else "pool.yaml"
TOP_N = int(sys.argv[2]) if len(sys.argv) > 2 else 16


def fetch(url, data=None, headers=None, timeout=40):
    req = urllib.request.Request(url, data=data, headers=headers or {"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def parse_ovpn(text):
    cfg = {"proto": None, "remote": None, "cipher": None, "auth": None, "ca": None,
           "cert": None, "key": None, "comp_lzo": None}
    block = None
    block_lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if line in ("<ca>", "<cert>", "<key>"):
            block = line[1:-1]
            block_lines = []
            continue
        if line in ("</ca>", "</cert>", "</key>"):
            cfg[block] = "\n".join(block_lines) + "\n"
            block = None
            continue
        if block:
            block_lines.append(raw)
            continue
        parts = line.split()
        if not parts:
            continue
        key = parts[0].lower()
        if key == "proto" and len(parts) > 1:
            cfg["proto"] = parts[1].lower()
        elif key == "remote" and len(parts) >= 3:
            cfg["remote"] = (parts[1], int(parts[2]))
            if len(parts) > 3:
                cfg["proto"] = parts[3].lower()
        elif key == "cipher" and len(parts) > 1:
            cfg["cipher"] = parts[1]
        elif key == "data-ciphers" and len(parts) > 1:
            cfg.setdefault("data_ciphers", parts[1].split(":"))
        elif key == "auth" and len(parts) > 1:
            cfg["auth"] = parts[1]
        elif key in ("comp-lzo", "compress"):
            cfg["comp_lzo"] = parts[1] if len(parts) > 1 else "yes"
    return cfg


def tcp_probe(node):
    host, port = node["server"], node["port"]
    try:
        with socket.create_connection((host, port), timeout=6):
            node["tcp_ok"] = True
    except OSError:
        node["tcp_ok"] = False
    return node


def main():
    rows = []
    seen = set()
    for api in APIS:
        try:
            raw = fetch(api).decode("utf-8", "replace")
        except Exception as e:
            print(f"{api} failed: {e}", file=sys.stderr)
            continue
        lines = [ln for ln in raw.splitlines() if ln and not ln.startswith("*")]
        if lines and lines[0].startswith("#"):
            lines[0] = lines[0][1:]
        for row in csv.DictReader(io.StringIO("\n".join(lines))):
            key = (row.get("HostName"), row.get("IP"))
            if key not in seen:
                seen.add(key)
                rows.append(row)
    if not rows:
        print("official APIs failed, trying third-party mirror", file=sys.stderr)
        raw = fetch(MIRROR).decode("utf-8", "replace")
        lines = [ln for ln in raw.splitlines() if ln and not ln.startswith("*")]
        if lines and lines[0].startswith("#"):
            lines[0] = lines[0][1:]
        rows = list(csv.DictReader(io.StringIO("\n".join(lines))))
    nodes = []
    for row in rows:
        if (row.get("CountryShort") or "").upper() != "JP":
            continue
        host_name = row.get("HostName") or ""
        if host_name.lower().startswith("public-vpn"):
            continue
        try:
            ovpn = base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode("utf-8", "replace")
        except Exception:
            continue
        cfg = parse_ovpn(ovpn)
        if not cfg["remote"] or not cfg["ca"]:
            continue
        proto = (cfg["proto"] or "").replace("-client", "")
        if proto != "tcp":
            continue
        server, port = cfg["remote"]
        def num(k, cast=float, default=0):
            try:
                return cast(row.get(k) or default)
            except ValueError:
                return default
        nodes.append({
            "hostname": host_name,
            "server": server,
            "port": port,
            "cipher": cfg["cipher"] or "AES-128-CBC",
            "auth": cfg["auth"] or "SHA1",
            "ca": cfg["ca"],
            "cert": cfg["cert"],
            "key": cfg["key"],
            "score": num("Score"),
            "ping": num("Ping", float, 999),
            "speed_mbps": num("Speed") / 1e6,
            "sessions": num("NumVpnSessions", int),
            "ip": row.get("IP") or server,
        })
    print(f"JP TCP candidates (non-public-relay): {len(nodes)}", file=sys.stderr)
    if not nodes:
        print("no candidates", file=sys.stderr)
        return 1

    # IP type check (node IPs only)
    try:
        payload = json.dumps([{"query": n["ip"], "fields": "status,countryCode,isp,proxy,hosting,query"} for n in nodes]).encode()
        resp = fetch("http://ip-api.com/batch", data=payload,
                     headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"})
        info = {d.get("query"): d for d in json.loads(resp)}
        for n in nodes:
            d = info.get(n["ip"], {})
            n["isp"] = d.get("isp") or ""
            n["proxy"] = bool(d.get("proxy"))
            n["hosting"] = bool(d.get("hosting"))
            n["country"] = d.get("countryCode") or ""
    except Exception as e:
        print(f"ip-api check failed: {e}", file=sys.stderr)
        for n in nodes:
            n.update(isp="", proxy=False, hosting=False, country="")

    nodes = [n for n in nodes if not n["hosting"] and n["country"] in ("JP", "")]
    print(f"after hosting/country filter: {len(nodes)}", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=16) as ex:
        nodes = list(ex.map(tcp_probe, nodes))
    nodes = [n for n in nodes if n["tcp_ok"]]
    print(f"TCP reachable: {len(nodes)}", file=sys.stderr)
    if not nodes:
        print("none reachable", file=sys.stderr)
        return 1

    # clean first, then speed per existing session (less loaded nodes first)
    nodes.sort(key=lambda n: (n["proxy"], -n["speed_mbps"] / (n["sessions"] + 20), n["ping"]))
    picked = nodes[:TOP_N]

    import yaml
    proxies = []
    for i, n in enumerate(picked, 1):
        isp_short = re.sub(r"[^A-Za-z0-9]+", "-", n["isp"]).strip("-")[:24] or "JP"
        proxies.append({
            "name": f"JP-Home-{i:02d}-{isp_short}",
            "type": "openvpn",
            "server": n["server"],
            "port": n["port"],
            "proto": "tcp",
            "udp": False,
            "username": "vpn",
            "password": "vpn",
            "cipher": n["cipher"],
            "data-ciphers": [n["cipher"]],
            "data-ciphers-fallback": n["cipher"],
            "auth": n["auth"],
            "comp-lzo": "no",
            "ca": n["ca"],
            "cert": n["cert"],
            "key": n["key"],
        })
    with open(OUT, "w", encoding="utf-8") as f:
        yaml.safe_dump({"proxies": proxies}, f, allow_unicode=True, sort_keys=False, width=1000)
    summary = [{
        "name": p["name"], "isp": n["isp"], "proxy_flag": n["proxy"],
        "speed_mbps_claimed": round(n["speed_mbps"], 1), "ping_ms_claimed": n["ping"],
        "sessions": n["sessions"],
    } for p, n in zip(proxies, picked)]
    print(json.dumps({"picked": len(picked), "nodes": summary}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
