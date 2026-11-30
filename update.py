import base64
import bisect
import collections
import csv
import ipaddress
import json
import pathlib
import urllib.request
from urllib.parse import quote, urlsplit

SOURCE = "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"
GEO = "https://github.com/sapics/ip-location-db/releases/download/latest/server-country-ipv4.csv"
LIMIT = 12
PER_COUNTRY = 2
NAMES = {"DE":"Германия","NL":"Нидерланды","FR":"Франция","US":"США","GB":"Великобритания","JP":"Япония","FI":"Финляндия","SE":"Швеция","PL":"Польша","SG":"Сингапур","CA":"Канада","HK":"Гонконг","KR":"Южная Корея","CH":"Швейцария","AT":"Австрия","IT":"Италия","ES":"Испания","TR":"Турция","RU":"Россия","UA":"Украина","KZ":"Казахстан","AU":"Австралия","BR":"Бразилия","IN":"Индия","CZ":"Чехия","NO":"Норвегия","BE":"Бельгия","RO":"Румыния","TW":"Тайвань","AE":"ОАЭ","IL":"Израиль","ID":"Индонезия","VN":"Вьетнам","TH":"Таиланд","MY":"Малайзия","IE":"Ирландия","DK":"Дания","PT":"Португалия","BG":"Болгария","LT":"Литва","LV":"Латвия","EE":"Эстония","HU":"Венгрия","MX":"Мексика","ZA":"ЮАР","IS":"Исландия","MD":"Молдова","AM":"Армения","GE":"Грузия","RS":"Сербия","CY":"Кипр","GR":"Греция","NZ":"Новая Зеландия","CN":"Китай"}
def get(url, limit):
    with urllib.request.urlopen(url, timeout=60) as response:
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Download too large")
    return raw
def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
def load_geo():
    rows = []
    for row in csv.reader(get(GEO, 80_000_000).decode("utf-8-sig").splitlines()):
        if len(row) != 3:
            continue
        a, b, cc = row
        try:
            a, b = int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))
        except ValueError:
            continue
        if len(cc) == 2 and cc.isascii() and cc.isalpha() and cc not in ("ZZ","XX"):
            rows.append((a,b,cc.upper()))
    rows.sort()
    if not rows:
        raise ValueError("Empty geolocation database")
    return rows, [row[0] for row in rows]
def parse(line):
    if not line.startswith(("vless://","vmess://","trojan://","ss://")) or len(line)>16000 or any(c.isspace() for c in line):
        return None
    base = line.split("#",1)[0]
    proto = base.split(":",1)[0]
    obj = None
    if proto == "vmess":
        obj = json.loads(decode(base[8:]))
        host, port = obj["add"], int(obj["port"])
        if not obj.get("id"):
            return None
    else:
        p = urlsplit(base)
        host, port = p.hostname, p.port
        if not p.username:
            return None
    ip = ipaddress.IPv4Address(host)
    if not ip.is_global or not port or not 1 <= port <= 65535:
        return None
    priority = 0 if proto == "vless" and "security=reality" in base and "type=tcp" in base else 1
    return priority, ip, proto, base, obj
def main():
    raw = get(SOURCE, 8_000_000)
    data = b"".join(raw.split()).decode("ascii")
    lines = decode(data).decode("utf-8").splitlines()
    rows, starts = load_geo()
    candidates = []
    for line in lines:
        try:
            item = parse(line.strip())
            if item:
                candidates.append(item)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    candidates.sort(key=lambda item:item[0])
    groups = collections.defaultdict(list)
    seen = set()
    for _, ip, proto, base, obj in candidates:
        if ip in seen:
            continue
        pos = bisect.bisect_right(starts, int(ip)) - 1
        if pos < 0 or int(ip) > rows[pos][1]:
            continue
        cc = rows[pos][2]
        if len(groups[cc]) >= PER_COUNTRY:
            continue
        seen.add(ip)
        groups[cc].append((proto, base, obj))
    try:
        extra = json.loads(pathlib.Path("/usr/share/iso-codes/json/iso_3166-1.json").read_text())
        for entry in extra["3166-1"]:
            NAMES.setdefault(entry["alpha_2"], entry["name"])
    except (OSError, ValueError, KeyError):
        pass
    selected = []
    for i in range(PER_COUNTRY):
        for cc, items in groups.items():
            if i >= len(items):
                continue
            proto, base, obj = items[i]
            flag = "".join(chr(127397+ord(c)) for c in cc)
            label = f"{flag} {NAMES.get(cc,cc)} • {proto.upper()} {i+1}"
            if obj is not None:
                obj["ps"] = label
                node = "vmess://" + base64.b64encode(json.dumps(obj,ensure_ascii=False,separators=(",",":")).encode()).decode()
            else:
                node = base + "#" + quote(label, safe="")
            selected.append(node)
            if len(selected) == LIMIT:
                break
        if len(selected) == LIMIT:
            break
    if not selected:
        raise RuntimeError("No matching nodes; previous subscription preserved")
    output = pathlib.Path("subscription.txt")
    temp = output.with_suffix(".tmp")
    temp.write_text("#profile-title: Melo VPN\n#profile-update-interval: 1\n" + "\n".join(selected) + "\n", encoding="utf-8")
    temp.replace(output)
    print(f"Published {len(selected)} nodes")
if __name__ == "__main__":
    main()
