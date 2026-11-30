import base64
import pathlib
import urllib.request
from urllib.parse import urlsplit

SOURCE = "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"
def main():
    with urllib.request.urlopen(SOURCE, timeout=30) as response:
        raw = response.read(8_000_001)
    if len(raw) > 8_000_000:
        raise ValueError("Source too large")
    data = b"".join(raw.split())
    decoded = base64.b64decode(data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True).decode("utf-8")
    nodes = {}
    for line in decoded.splitlines():
        line = line.strip()
        if not line.startswith(("vless://", "vmess://", "trojan://", "ss://")):
            continue
        if any(c.isspace() for c in line):
            continue
        if len(line) > 16000:
            continue
        try:
            if line.startswith("vmess://"):
                import json
                payload = line[8:].split("#", 1)[0]
                obj = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
                if not obj.get("add") or not obj.get("id") or not 1 <= int(obj["port"]) <= 65535:
                    continue
                key = json.dumps({k:v for k,v in obj.items() if k != "ps"}, sort_keys=True)
            else:
                parsed = urlsplit(line)
                if not parsed.hostname:
                    continue
                key = line.split("#", 1)[0]
        except (ValueError, KeyError, TypeError):
            continue
        nodes.setdefault(key, line)
    if not nodes:
        raise RuntimeError("No compatible nodes; preserving previous subscription")
    pathlib.Path("subscription.txt").write_text("#profile-title: Melo VPN\n#profile-update-interval: 1\n" + "\n".join(nodes.values()) + "\n", encoding="utf-8")
    print(f"Published {len(nodes)} unique configurations")
if __name__ == "__main__":
    main()
