import base64
import collections
import concurrent.futures
import ipaddress
import json
import pathlib
import random
import re
import subprocess
import tempfile
import time
import urllib.request
import uuid
from urllib.parse import parse_qs, quote, unquote, urlsplit

SOURCE = "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
LIMIT, PER_COUNTRY, MAX_TESTS, WORKERS = 12, 2, 700, 20
NAMES = {"DE":"Германия","NL":"Нидерланды","FR":"Франция","US":"США","GB":"Великобритания","JP":"Япония","FI":"Финляндия","SE":"Швеция","PL":"Польша","SG":"Сингапур","CA":"Канада","HK":"Гонконг","KR":"Южная Корея","CH":"Швейцария","AT":"Австрия","IT":"Италия","ES":"Испания","TR":"Турция","RU":"Россия","UA":"Украина","KZ":"Казахстан","AU":"Австралия","BR":"Бразилия","IN":"Индия","CZ":"Чехия","NO":"Норвегия","BE":"Бельгия","RO":"Румыния","TW":"Тайвань","AE":"ОАЭ","IL":"Израиль","ID":"Индонезия","VN":"Вьетнам","TH":"Таиланд","MY":"Малайзия","IE":"Ирландия","DK":"Дания","PT":"Португалия","BG":"Болгария","LT":"Литва","LV":"Латвия","EE":"Эстония","HU":"Венгрия","MX":"Мексика","ZA":"ЮАР","IS":"Исландия","MD":"Молдова","AM":"Армения","GE":"Грузия","RS":"Сербия","CY":"Кипр","GR":"Греция","NZ":"Новая Зеландия","CN":"Китай"}
def decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def get_source():
    with urllib.request.urlopen(SOURCE, timeout=30) as r:
        raw = r.read(8_000_001)
    if len(raw) > 8_000_000:
        raise ValueError("Source too large")
    text = raw.decode("utf-8-sig")
    if not any(x in text for x in ("vless://", "trojan://", "ss://")):
        text = decode("".join(text.split())).decode("utf-8")
    return text.splitlines()
def candidate(line):
    base = line.strip().split("#", 1)[0]
    if len(base) > 16000 or any(c.isspace() for c in base):
        return None
    p = urlsplit(base)
    if p.scheme not in ("vless", "trojan", "ss") or not p.username:
        return None
    ip = ipaddress.IPv4Address(p.hostname)
    if not ip.is_global or not p.port:
        return None
    q = {k: v[0] for k,v in parse_qs(p.query, keep_blank_values=True).items()}
    if p.scheme == "ss":
        if q or p.path not in ("","/"):
            return None
        user = unquote(p.username)
        if p.password is not None:
            method, password = user, unquote(p.password)
        else:
            method, password = decode(user).decode().split(":",1)
        if method not in ("aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305"):
            return None
        outbound = {"protocol":"shadowsocks","settings":{"servers":[{"address":str(ip),"port":p.port,"method":method,"password":password}]}}
        return base, str(ip), "SS", outbound
    network = q.get("type","tcp")
    security = q.get("security","tls" if p.scheme=="trojan" else "none")
    if network not in ("tcp","raw","ws","grpc") or security not in ("tls","reality","none"):
        return None
    if security == "reality" and network == "ws":
        return None
    if q.get("headerType","none") != "none" or q.get("allowInsecure","0") not in ("0","false",""):
        return None
    stream = {"network": "raw" if network=="tcp" else network, "security":security}
    if network == "ws":
        stream["wsSettings"] = {"path":q.get("path","/"),"headers":{"Host":q.get("host",q.get("sni",str(ip)))}}
    if network == "grpc":
        stream["grpcSettings"] = {"serviceName":q.get("serviceName",""),"multiMode":q.get("mode")=="multi"}
    if security == "reality":
        if not q.get("pbk") or not q.get("sni"):
            return None
        stream["realitySettings"] = {"serverName":q["sni"],"fingerprint":q.get("fp") or "chrome","password":q["pbk"],"shortId":q.get("sid",""),"spiderX":q.get("spx","")}
    elif security == "tls":
        stream["tlsSettings"] = {"serverName":q.get("sni") or q.get("host") or str(ip),"allowInsecure":False}
        if q.get("fp"):
            stream["tlsSettings"]["fingerprint"] = q["fp"]
        if q.get("alpn"):
            stream["tlsSettings"]["alpn"] = q["alpn"].split(",")
    if p.scheme == "vless":
        ident = str(uuid.UUID(unquote(p.username)))
        if q.get("encryption","none") != "none":
            return None
        user = {"id":ident,"encryption":"none"}
        if q.get("flow"):
            if q["flow"] != "xtls-rprx-vision":
                return None
            user["flow"] = q["flow"]
        settings = {"vnext":[{"address":str(ip),"port":p.port,"users":[user]}]}
    else:
        settings = {"servers":[{"address":str(ip),"port":p.port,"password":unquote(p.username)}]}
    return base, str(ip), p.scheme.upper(), {"protocol":p.scheme,"settings":settings,"streamSettings":stream}
def trace(port=None):
    cmd = ["curl","--silent","--show-error","--fail","--noproxy","","--connect-timeout","5","--max-time","9","--proto","=https"]
    if port:
        cmd += ["--proxy",f"socks5h://127.0.0.1:{port}"]
    else:
        cmd += ["--proxy",""]
    result = subprocess.run(cmd+[TRACE],capture_output=True,text=True,timeout=11)
    if result.returncode:
        return None
    fields = dict(line.split("=",1) for line in result.stdout.splitlines() if "=" in line)
    ip = str(ipaddress.ip_address(fields.get("ip","")))
    cc = fields.get("loc","").upper()
    if not re.fullmatch("[A-Z]{2}",cc) or cc in ("XX","ZZ"):
        return None
    return ip,cc
def check(task):
    index,item,direct = task
    base,host,proto,outbound = item
    port = 20000 + index
    config = {"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[outbound]}
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp)/"config.json"
        path.write_text(json.dumps(config))
        proc = subprocess.Popen(["xray","run","-c",str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            time.sleep(.35)
            if proc.poll() is not None:
                return None
            result = trace(port)
            if not result or result[0] == direct:
                return None
            return time.monotonic()-start,result[1],result[0],base,proto,host
        except (ValueError,OSError,subprocess.SubprocessError):
            return None
        finally:
            proc.kill() if proc.poll() is None else None
            proc.wait()
def main():
    direct = trace()
    if not direct:
        raise RuntimeError("Cannot verify direct internet connection")
    lines = get_source()
    random.Random(int(time.time())//3600).shuffle(lines)
    seen = set()
    items = []
    for line in lines:
        try:
            item = candidate(line)
            if item and item[1] not in seen:
                seen.add(item[1])
                items.append(item)
        except (ValueError,TypeError,UnicodeError,KeyError,AttributeError):
            continue
    if not items:
        raise RuntimeError("No compatible candidates from source")
    items = items[:MAX_TESTS]
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for offset in range(0,len(items),48):
            tasks = [(i,items[i],direct[0]) for i in range(offset,min(offset+48,len(items)))]
            found.extend(r for r in pool.map(check,tasks) if r is not None)
            capacity = sum(min(PER_COUNTRY,n) for n in collections.Counter(r[1] for r in found).values())
            print(f"Tested {min(offset+48,len(items))}/{len(items)}; HTTPS passed: {len(found)}",flush=True)
            if capacity >= LIMIT and len({r[1] for r in found}) >= 6:
                break
    groups = collections.defaultdict(list)
    egress = set()
    for latency,cc,ip,base,proto,host in sorted(found):
        if ip in egress or len(groups[cc]) >= PER_COUNTRY:
            continue
        egress.add(ip)
        groups[cc].append((base,proto))
    selected = []
    for i in range(PER_COUNTRY):
        for cc,group in groups.items():
            if i>=len(group):
                continue
            base,proto = group[i]
            flag = "".join(chr(127397+ord(c)) for c in cc)
            label = f"{flag} {NAMES.get(cc,cc)} • {proto} {i+1}"
            selected.append(base+"#"+quote(label,safe=""))
            if len(selected)==LIMIT:
                break
        if len(selected)==LIMIT:
            break
    path = pathlib.Path("subscription.txt")
    tmp = path.with_suffix(".tmp")
    tmp.write_text("#profile-title: Melo VPN\n#profile-update-interval: 1\n"+"\n".join(selected)+"\n",encoding="utf-8")
    tmp.replace(path)
    pathlib.Path("status.json").write_text(json.dumps({"checked_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),"passed":len(found),"published":len(selected)},indent=2)+"\n")
    print(f"Published {len(selected)} tested nodes")
if __name__=="__main__":
    main()
