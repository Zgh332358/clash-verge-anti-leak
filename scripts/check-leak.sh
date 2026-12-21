#!/usr/bin/env bash
# One-click Mihomo / Clash anti-leak audit script for macOS / Linux
set -euo pipefail

PROXY_PORT="${1:-7897}"

echo "=== 1. DNS Mode Check (FakeIP 198.18.x.x vs Real IP) ==="
for d in google.com www.gstatic.com dl.google.com services.googleapis.cn baidu.com; do
  ip=$(dig +short A "$d" 2>/dev/null | tr '\n' ',' | sed 's/,$//')
  if [[ "$ip" == 198.18.* ]]; then
    flag="[FakeIP - may trigger Chrome LNA]"
  else
    flag="[Real IP]"
  fi
  printf "  %-26s A=[%s]  %s\n" "$d" "$ip" "$flag"
done

echo ""
echo "=== 2. DNS Leak Test (Google TXT + Akamai ECS TXT + whoami.akamai.net) ==="
txt_def=$(dig +short TXT o-o.myaddr.l.google.com 2>/dev/null | tr -d '"' | tr '\n' ',' | sed 's/,$//')
txt_8888=$(dig +short TXT o-o.myaddr.l.google.com @8.8.8.8 2>/dev/null | tr -d '"' | tr '\n' ',' | sed 's/,$//')
aka_help=$(dig +short TXT whoami.ds.akahelp.net 2>/dev/null | tr -d '"' | tr '\n' '|' | sed 's/|$//')
ak=$(dig +short A whoami.akamai.net 2>/dev/null | tr '\n' ',' | sed 's/,$//')
echo "  o-o.myaddr.l.google.com (default)  -> ${txt_def}"
echo "  o-o.myaddr.l.google.com (@8.8.8.8) -> ${txt_8888}"
echo "  whoami.ds.akahelp.net   (TXT/ECS)  -> ${aka_help}"
echo "  whoami.akamai.net       (A)        -> ${ak}"

echo ""
echo "=== 3. Egress & Split-Routing Check ==="
echo "  [Overseas via TUN - Cloudflare Trace]"
curl -4 -s --max-time 6 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|loc|colo)=' | sed 's/^/    /'
echo "  [Overseas via Proxy 127.0.0.1:${PROXY_PORT} - Cloudflare Trace]"
curl -x "http://127.0.0.1:${PROXY_PORT}" -s --max-time 6 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|loc|colo)=' | sed 's/^/    /'
echo "  [Domestic Split Check - myip.ipip.net]"
curl -4 -s --max-time 6 https://myip.ipip.net | sed 's/^/    /'
echo ""
echo "  [IPv6 Leak Check]"
if v6=$(curl -6 -s --max-time 4 https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|loc)='); then
  echo "$v6" | sed 's/^/    IPv6 active: /'
else
  echo "    IPv6 unreachable / disabled (no IPv6 leak)"
fi
