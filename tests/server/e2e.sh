#!/bin/bash
# Uses oxiwg-server on a real WireGuard server: the kernel's module, wg-quick and systemd, with
# two devices in network namespaces of the same machine.
# It changes network settings and /etc/wireguard: run it only on a throwaway machine, as root.
# usage: e2e.sh <path to oxiwg-server>   (WIREGUARD_GO=1 to accept a machine without the module)
set -uo pipefail

program=$(realpath "$1")
service=oxiwg-server-watch@wg0
conf=/etc/wireguard/wg0.conf
work=$(mktemp -d)
failed=0
if [ -e "$conf" ]; then
  echo "$conf exists: this is not a throwaway machine" >&2
  exit 1
fi

ok() { echo "ok    $1"; }
bad() {
  echo "FAIL  $1"
  failed=1
}
# check <what> <command...>
check() {
  local what=$1
  shift
  if "$@" > /dev/null 2>&1; then ok "$what"; else bad "$what"; fi
}
not() { ! "$@"; }
# Up to $1 seconds for the rest to work.
within() {
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 0.2
  done
}
server() { "$program" -i wg0 "$@"; }
in_dev() { ip netns exec "$@"; }
# connect <device> <configuration>: replaces the one it had. Each has its own interface name because
# wireguard-go has one socket per name, whatever the namespace.
connect() {
  disconnect "$1"
  # Ubuntu's AppArmor profile only lets wg-quick read from here.
  cp "$work/$2" "/etc/wireguard/wg-$1.conf"
  if ! in_dev "$1" wg-quick up "wg-$1" > "$work/up" 2>&1; then
    bad "the VPN of $1 starts"
    cat "$work/up"
  fi
}
disconnect() {
  in_dev "$1" ip link del "wg-$1" 2> /dev/null
  within 3 test ! -S "/var/run/wireguard/wg-$1.sock"
}
reaches() { in_dev "$1" ping -c1 -W1 10.8.0.1; }
sees() { in_dev "$1" ping -c1 -W1 "$2"; }
# The firewall without this tool's rules.
other_rules() {
  iptables-save | grep -v '^#\|^:'
  nft list tables | grep -v oxiwg
}
stays_out() { ! within 6 reaches "$1"; }
address_of() { sed -n 's/^Address = //p' "$work/$1"; }
service_is() { [ "$(systemctl is-active "$service")" = "$1" ] && [ "$(systemctl is-enabled "$service")" = "$2" ]; }
pending() { server list | grep -q 'new keys not used yet'; }

# --- The server and the machines of the two devices ---
i=2
for dev in dev1 dev2; do
  ip netns add "$dev"
  ip link add "to-$dev" type veth peer name eth0 netns "$dev"
  ip addr add "192.0.2.$((i * 4 + 1))/30" dev "to-$dev"
  ip link set "to-$dev" up
  ip -n "$dev" addr add "192.0.2.$((i * 4 + 2))/30" dev eth0
  ip -n "$dev" link set eth0 up
  ip -n "$dev" link set lo up
  # Only the server's public address: with a default route, 10.8.0.1 would answer outside the VPN too.
  ip -n "$dev" route add 198.51.100.1 via "192.0.2.$((i * 4 + 1))"
  i=$((i + 1))
done
ip addr add 198.51.100.1/32 dev lo
# "Internet": another machine that is only reachable through the server.
ip netns add inet
ip link add to-inet type veth peer name eth0 netns inet
ip addr add 203.0.113.1/24 dev to-inet
ip link set to-inet up
ip -n inet addr add 203.0.113.9/24 dev eth0
ip -n inet link set eth0 up
ip -n inet route add default via 203.0.113.1
sysctl -qw net.ipv4.ip_forward=1
umask 077
mkdir -p /etc/wireguard
cat > "$conf" << EOF
# My server
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = $(wg genkey)
PostUp = true # nothing
PostUp = iptables -I FORWARD -i %i -j ACCEPT; iptables -I FORWARD -o %i -j ACCEPT
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT

# Written by hand
[Peer]
PublicKey = $(wg genkey | wg pubkey)
AllowedIPs = 10.8.0.2/32
EOF
wg-quick up wg0 || exit 1
if ip -d link show wg0 | grep -q wireguard && [ ! -S /var/run/wireguard/wg0.sock ]; then
  ok "wg0 uses the kernel's WireGuard ($(uname -r))"
elif [ "${WIREGUARD_GO:-}" = 1 ]; then
  echo "note  wg0 doesn't use the kernel's WireGuard"
else
  bad "wg0 uses the kernel's WireGuard"
fi
check "without the VPN, a device doesn't reach the server's address in it" not reaches dev1
server setup --endpoint 198.51.100.1 --dns none --allowed-ips 10.8.0.0/24,203.0.113.0/24 > /dev/null

# --- Devices ---
server add ana > "$work/ana"
server add beto > "$work/beto"
connect dev1 ana
connect dev2 beto
check "a new device connects" within 10 reaches dev1
check "another one too" within 10 reaches dev2
ip netns exec dev2 ping -i 0.2 10.8.0.1 > "$work/beto-ping" &
beto_ping=$!
server pause ana
check "a paused device is out" stays_out dev1
server resume ana
check "a resumed device comes back" within 30 reaches dev1
server rotate ana --yes > "$work/ana2"
check "rotated: the old keys are out" stays_out dev1
connect dev1 ana2
check "rotated: the new ones connect" within 10 reaches dev1
kill -INT "$beto_ping"
wait "$beto_ping"
check "the other device lost nothing meanwhile" grep -q ' 0% packet loss' "$work/beto-ping"

# --- New keys without cutting it ---
# From here on dev2 is another device for ana: beto goes away.
disconnect dev2
check "no service before it is needed" not service_is active enabled
server rotate ana --keep-old > "$work/ana3"
check "the service starts" within 5 service_is active enabled
check "same address" test "$(address_of ana3)" = "$(address_of ana2)"
sleep 5
check "the old keys go on working" reaches dev1
check "still waiting" pending

server rotate ana --cancel
check "discarded: the service stops" within 5 service_is inactive disabled
check "discarded: the old keys work" reaches dev1
server rotate ana --keep-old > "$work/ana4"
server rotate ana --cancel
server rotate ana --keep-old > "$work/ana4"
sleep 3
check "new keys right after discarding others: the service runs" service_is active enabled

wg-quick down wg0 > /dev/null 2>&1
wg-quick up wg0 > /dev/null 2>&1
check "after restarting the interface: the old keys work" within 30 reaches dev1
check "after restarting the interface: still waiting" pending

pid=$(systemctl show -p MainPID --value "$service")
if [ "$pid" -gt 1 ]; then kill -9 "$pid"; else bad "the service has a process"; fi
check "the service comes back if it is killed" within 15 service_is active enabled

ip netns exec dev1 ping -i 0.2 10.8.0.1 > "$work/old-ping" &
old_ping=$!
start=$(date +%s%N)
connect dev2 ana4
if within 10 reaches dev2 > /dev/null; then
  ok "the new keys connect, $((($(date +%s%N) - start) / 1000000)) ms after turning the VPN on"
else
  bad "the new keys connect"
fi
kill -INT "$old_ping"
wait "$old_ping"
check "the old keys worked until then" grep -q 'bytes from' "$work/old-ping"
check "the old keys are out" stays_out dev1
check "nothing is waiting" not pending
check "the service turns itself off" within 5 service_is inactive disabled
check "one device with that name" test "$(grep -c '^# Name = ana$' "$conf")" = 1
check "nothing left in the file" not grep -q NewKeysFor "$conf"
check "what was written by hand is there" grep -q '^PostUp = true # nothing$' "$conf"

server undo --yes
check "undone: the old keys are back" within 30 reaches dev1

# --- By person and until a date ---
server rotate ana --yes > "$work/ana5"
connect dev1 ana5
server person ana Caro
server person beto Caro
server expire ana 30d
check "with a date: the service runs" within 5 service_is active enabled
check "with a date: it connects" within 10 reaches dev1
date=$(sed -n 's/^# Expires = //p' "$conf")
# As if the days had gone by.
sed -i "s/^# Expires = $date$/# Expires = 2026-01-31/" "$conf"
check "expired: it is out" within 6 stays_out dev1
check "expired: list says so" sh -c "'$program' -i wg0 list | grep -q 'ana .*paused, expired 2026-01-31'"
check "expired: the service turns itself off" within 5 service_is inactive disabled
check "expired: it can't be resumed" not server resume ana
server expire ana never
server resume ana
check "without a date: it comes back" within 30 reaches dev1
server list > /dev/null
disconnect dev1
wg-quick down wg0 > /dev/null 2>&1
wg-quick up wg0 > /dev/null 2>&1
check "after a restart: list knows when it was last seen" sh -c "'$program' -i wg0 list | grep -q 'ana .*seen just now'"
# As if months had gone by.
sed -Ei 's/"(known|allowed|seen|since)":[0-9]+/"\1":1780000000/g' /var/lib/oxiwg-server/wg0/history.json
check "unused: list says so" sh -c "'$program' -i wg0 list | grep -q 'ana .*UNUSED for [0-9]* days'"
connect dev1 ana5
check "used again: it connects" within 10 reaches dev1
check "used again: no warning" sh -c "! '$program' -i wg0 list | grep -q 'ana .*UNUSED'"

# --- Isolation ---
# ana (dev1) and beto (dev2) are Caro's.
connect dev2 beto
ana=$(address_of ana5)
beto=$(address_of beto)
beto=${beto%/*}
check "isolation is off: they reach each other" within 10 sees dev1 "$beto"
other_rules > "$work/rules-before"
server setup --isolate people > /dev/null
check "by person: the service runs" within 5 service_is active enabled
check "by person: hers reach each other" within 5 sees dev1 "$beto"
server person beto none
check "by person: another one's doesn't" not sees dev1 "$beto"
check "by person: nor the other way" not sees dev2 "${ana%/*}"
check "isolated: the server answers" sees dev1 10.8.0.1
check "isolated: the Internet works" sees dev1 203.0.113.9
check "isolated: also for the other" sees dev2 203.0.113.9
server person beto Caro
check "by person: hers again" within 5 sees dev1 "$beto"
server setup --isolate devices > /dev/null
check "by device: not even hers" not sees dev1 "$beto"
wg-quick down wg0 > /dev/null 2>&1
wg-quick up wg0 > /dev/null 2>&1
check "after a restart: it connects" within 30 sees dev1 203.0.113.9
within 30 sees dev2 203.0.113.9 > /dev/null
check "after a restart: isolated" not sees dev1 "$beto"
nft delete table inet oxiwg_server_wg0
check "rules removed: list says so" sh -c "'$program' -i wg0 list | grep -q 'NOT isolated'"
check "rules removed: they come back on their own" within 25 not sees dev1 "$beto"
check "the other rules are the same" sh -c "$(declare -f other_rules); other_rules | diff - '$work/rules-before'"
server setup --isolate off > /dev/null
check "off: they reach each other" within 5 sees dev1 "$beto"
check "off: nothing is left in the firewall" sh -c "! nft list tables | grep oxiwg"
check "off: the service turns itself off" within 5 service_is inactive disabled

server pause --person caro
check "paused by person" stays_out dev1

echo
server list
journalctl -u "$service" --no-pager -o cat 2> /dev/null | tail -20
if [ "$failed" = 0 ]; then echo "all good"; else echo "something failed"; fi
exit "$failed"
