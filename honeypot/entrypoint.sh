#!/bin/sh
# Runs as root ONLY to lock outbound traffic, then drops to an unprivileged user.
# Rule: the honeypot may talk to the dashboard network only. No internet.
set -u
FW=off
if iptables -F OUTPUT 2>/dev/null; then
  iptables -A OUTPUT -o lo -j ACCEPT &&
  iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT &&
  iptables -A OUTPUT -d "${ALLOW_NET:-172.30.0.0/24}" -j ACCEPT &&
  iptables -P OUTPUT DROP && FW=on
  ip6tables -P OUTPUT DROP 2>/dev/null || true
fi
echo "[entrypoint] egress firewall: $FW"
export EGRESS_FIREWALL=$FW
chown -R honey:honey /data 2>/dev/null || true
exec setpriv --reuid=honey --regid=honey --clear-groups --inh-caps=-all python -m app.main
