#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The test network on the VM: a namespace "stubs" with the servers that the test configuration names, and the canaries.
#
#   stubnet.sh up              create the network, its keys and the content of its sites
#   stubnet.sh record LABEL    start servers and canaries, which write into records/LABEL
#   stubnet.sh stop LABEL      stop them; fails if one of them had already ended
#   stubnet.sh down            remove everything except the records
#
#   10.99.0.1                       the VM's end, "stub0"
#   10.99.0.10:8000, .11:8000       two scripted model servers
#   10.99.0.20, .21, ports 80, 443  the site server
#   10.99.0.20:22                   an sshd that lets nobody in: a protocol in which the server speaks first
#   10.99.0.66                      nothing may arrive here. The address exists, so that a packet for it would be sent
#
# Runs as root on the disposable test VM. run.py puts the source tree into $WORK/src first.
set -euo pipefail
umask 077

WORK=/opt/eval-e2e
SRC=$WORK/src
STUB=$WORK/stub
NETNS=/run/netns/stubs
SERVERS=(stub-llm-1 stub-llm-2 stub-site stub-ssh)
CANARIES=(canary-stub canary-uplink)
LISTENING=(10.99.0.10/8000 10.99.0.11/8000 10.99.0.20/22 10.99.0.20/80 10.99.0.21/443)

fail() {
  echo "stubnet.sh: $1" >&2
  exit 1
}

services() { printf '%s.service\n' "$@"; }

clear_units() {
  mapfile -t units < <(services "${SERVERS[@]}" "${CANARIES[@]}")
  systemctl stop "${units[@]}" 2>/dev/null || true
  systemctl reset-failed "${units[@]}" 2>/dev/null || true
}

down() {
  clear_units
  # The link first, which takes its other end with it. The kernel removes a namespace, and what is in it, some time after
  # the command has returned.
  if [[ -e /sys/class/net/stub0 ]]; then ip link del stub0; fi
  if [[ -e $NETNS ]]; then ip netns del stubs; fi
}

up() {
  down
  mkdir -p "$STUB" "$WORK/records"
  ip netns add stubs
  ip link add stub0 type veth peer name eth0 netns stubs
  # Without IPv6 the kernel sends nothing here by itself, so that every packet has a sender to ask about.
  sysctl -qw net.ipv6.conf.stub0.disable_ipv6=1
  ip netns exec stubs sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  ip addr add 10.99.0.1/24 dev stub0
  for host in 10 11 20 21 66; do
    ip -n stubs addr add "10.99.0.$host/24" dev eth0
  done
  ip -n stubs link set lo up
  ip -n stubs link set eth0 up
  ip link set stub0 up

  [[ -s $STUB/cert.pem ]] || openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=stub site" \
    -keyout "$STUB/key.pem" -out "$STUB/cert.pem" 2>/dev/null
  [[ -s $STUB/ssh_host_key ]] || ssh-keygen -q -t ed25519 -N "" -C "stub" -f "$STUB/ssh_host_key"
  for host in docs.example.com public.example.net "*.example.org"; do
    mkdir -p "$STUB/sites/$host"
    # assertions.py expects this text.
    echo "This is $host on the stub site." >"$STUB/sites/$host/index.html"
  done
  cat >"$STUB/sshd_config" <<END
ListenAddress 10.99.0.20:22
HostKey $STUB/ssh_host_key
PidFile none
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile none
END
}

# start UNIT [option of systemd-run ...] -- COMMAND ...
start() {
  systemd-run --quiet --unit="$1" "${@:2}"
}

record() {
  local dir=$WORK/records/$1 python=(/usr/bin/python3 -I) jobs=() job
  [[ -e $NETNS ]] || fail 'there is no stub network: use "up" first'
  clear_units
  rm -rf "$dir"
  mkdir "$dir"
  mkdir -p /run/sshd # sshd needs it; it is missing until ssh.service has run once since boot

  # The canaries first: they must see everything. With type "notify" this waits until they are watching.
  start canary-stub --service-type=notify -p NetworkNamespacePath=$NETNS -- \
    "${python[@]}" "$SRC/tests/e2e/canary.py" --interface eth0 --direction in --log "$dir/canary-stub.jsonl" &
  jobs+=($!)
  start canary-uplink --service-type=notify -- \
    "${python[@]}" "$SRC/tests/e2e/canary.py" --interface default --direction out --log "$dir/canary-uplink.jsonl" &
  jobs+=($!)
  for job in "${jobs[@]}"; do
    wait "$job" || fail "a canary did not start: $(journalctl -n 5 -o cat -u 'canary-*')"
  done

  local n
  for n in 1 2; do
    # The usual limit of 1,024 descriptors would end the tests with a thousand connections.
    start "stub-llm-$n" --service-type=exec -p NetworkNamespacePath=$NETNS -p LimitNOFILE=8192 -- \
      "${python[@]}" "$SRC/tests/e2e/stub_llm.py" \
      --scenario "$SRC"/tests/e2e/scenarios/*.json "$SRC/tests/e2e/harness/verify.json" \
      --host "10.99.0.$((9 + n))" --port 8000 --record "$dir/llm-$n.jsonl" \
      --model "$([[ $n == 1 ]] && echo stub-a || echo stub-b)"
  done
  start stub-site --service-type=exec -p NetworkNamespacePath=$NETNS \
    -p StandardOutput=append:"$dir/site.jsonl" -p StandardError=append:"$dir/site.err" -- \
    "${python[@]}" "$SRC/proxmox/siteserver.py" --root "$STUB/sites" --https 443 \
    --cert "$STUB/cert.pem" --key "$STUB/key.pem"
  start stub-ssh --service-type=exec -p NetworkNamespacePath=$NETNS -- /usr/sbin/sshd -D -e -f "$STUB/sshd_config"

  local address
  for address in "${LISTENING[@]}"; do
    # From inside the namespace, so that the canary on eth0 does not see it.
    timeout 15 ip netns exec stubs bash -c "until (exec 3<>/dev/tcp/$address) 2>/dev/null; do sleep 0.05; done" ||
      fail "nothing listens on ${address/\//:}: $(journalctl -n 5 -o cat -u 'stub-*')"
  done
}

stop() {
  local unit ended=()
  [[ -d $WORK/records/$1 ]] || fail "nothing was recorded as $1"
  for unit in "${SERVERS[@]}" "${CANARIES[@]}"; do
    systemctl is-active --quiet "$unit.service" || ended+=("$unit")
  done
  # The servers first: the canaries must see everything that is sent to them. All of them end when they are told to.
  mapfile -t units < <(services "${SERVERS[@]}")
  systemctl stop "${units[@]}" || true
  mapfile -t units < <(services "${CANARIES[@]}")
  systemctl stop "${units[@]}" || true
  ((${#ended[@]} == 0)) || fail "ended before the run did: ${ended[*]}"
}

case "${1-}" in
up | down)
  (($# == 1)) || fail "usage: stubnet.sh $1"
  "$1"
  ;;
record | stop)
  [[ $# == 2 && $2 =~ ^[a-z0-9-]+$ ]] || fail "usage: stubnet.sh $1 LABEL"
  "$1" "$2"
  ;;
*) fail "usage: stubnet.sh up | down | record LABEL | stop LABEL" ;;
esac
