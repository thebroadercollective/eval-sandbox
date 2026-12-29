#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Installs eval-sandbox on a clean Ubuntu 24.04 VM, or repeats the installation. It can be run again after any failure.
#   sudo ./install.sh [CONFIG]
set -euo pipefail
umask 022 # services that are not root must be able to read what is installed here

# The same values as in src/eval_sandbox/constants.py; tests/unit/test_packaging.py compares them.
INSTALL_ROOT=/opt/eval-sandbox
ETC=/etc/eval-sandbox
STATE=/var/lib/eval-sandbox
NFT_TABLE=eval_sandbox
WINDOW_MARK=0x5eb
WINDOW_SECONDS=3600
BASE_PACKAGES=(python3-venv nftables auditd bpftrace ca-certificates)

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
venv=$INSTALL_ROOT/venv
command=/usr/local/sbin/eval-sandbox
window_used=

fail() {
  echo "install.sh: $1" >&2
  exit 1
}

# Lets root and apt reach the internet for an hour. Only needed if our firewall is already active. Opening again renews
# the time; the flush is necessary, because adding an existing element does not.
open_window() {
  nft list table inet $NFT_TABLE >/dev/null 2>&1 || return 0
  window_used=1
  nft -f - <<END
flush set inet $NFT_TABLE window
add element inet $NFT_TABLE window { $WINDOW_MARK timeout ${WINDOW_SECONDS}s }
END
}

close_window() {
  [[ -z $window_used ]] || nft flush set inet $NFT_TABLE window
}

# Replaces directory $2 by a copy of $1. The old one stays until the copy is complete.
replace_tree() {
  rm -rf "$2.new"
  cp -dR --preserve=timestamps "$1" "$2.new"
  chmod -R u=rwX,go=rX "$2.new"
  rm -rf "$2"
  mv -T "$2.new" "$2"
}

# --- checks: nothing is changed ---------------------------------------------------------------------------------------

if (($# > 1)) || [[ ${1-} == -* ]]; then
  echo "usage: sudo ./install.sh [CONFIG]" >&2
  exit 2
fi
system=$(. /etc/os-release 2>/dev/null && echo "$ID $VERSION_ID") || true
[[ $system == "ubuntu 24.04" && $(id -u) == 0 ]] || fail "eval-sandbox must run as root on Ubuntu 24.04"
[[ $(uname -m) == x86_64 ]] || fail "eval-sandbox needs an x86_64 machine, this is $(uname -m)"

for unit in eval-supervisor.service eval-agent.service; do
  case $(systemctl show -p ActiveState --value "$unit") in
    active | activating | reloading | deactivating)
      fail 'a run is active: wait for it or use "eval-sandbox stop"'
      ;;
  esac
done

config=${1-}
if [[ -z $config && -e $ETC/config.toml ]]; then
  config=$ETC/config.toml
fi
if [[ -n $config ]]; then
  # Prints every problem and exits with 2, before the long upgrade.
  /usr/bin/python3 -I -B -c 'import sys
sys.path.insert(0, sys.argv[1])
from eval_sandbox import config
sys.exit(config.main(sys.argv[2:]))' "$here/src" "$config"
fi

# --- packages ---------------------------------------------------------------------------------------------------------

# The first change: without this file no run starts until `apply` has finished. An upgrade can bring back what `apply`
# has removed, and new code must not run with the files that the old code generated.
rm -f "$ETC/generated/applied.json"

trap 'close_window || echo "install.sh: the online window is still open; it closes by itself within an hour" >&2' EXIT
open_window

# Ubuntu's own update may be running, most likely right after the first boot. dpkg does not wait for it at all, and apt
# waits only for dpkg's lock (DPkg::Lock::Timeout), not for the one on the package lists.
systemctl stop apt-daily.timer apt-daily-upgrade.timer
for ((i = 0; i < 120; i++)); do
  [[ $(systemctl show -p ActiveState --value apt-daily.service apt-daily-upgrade.service) == *activating* ]] || break
  ((i > 0)) || echo "Waiting for Ubuntu's own update to finish"
  sleep 5
done

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
apt=(apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
  -o DPkg::Lock::Timeout=600 -o Acquire::ForceIPv4=true)
dpkg --configure -a
"${apt[@]}" update --error-on=any
"${apt[@]}" full-upgrade
"${apt[@]}" install "${BASE_PACKAGES[@]}"
install -d -m 0711 "$STATE"
date -u +%Y-%m-%dT%H:%M:%SZ >"$STATE/last-update"

# --- program ----------------------------------------------------------------------------------------------------------

install -d -m 0755 "$INSTALL_ROOT" "$ETC"
replace_tree "$here/harness" "$INSTALL_ROOT/harness"

lock_hash=$(sha256sum <"$here/requirements.lock")
lock_hash=${lock_hash%% *}
if [[ $(cat "$venv/.lock-sha256" 2>/dev/null) != "$lock_hash" ]]; then
  open_window # the upgrade may have taken long, or restarted nftables, which closes the window
  rm -rf "$venv"
  /usr/bin/python3 -I -m venv "$venv"
  "$venv/bin/pip" install --require-hashes --only-binary :all: --no-deps -r "$here/requirements.lock"
  echo "$lock_hash" >"$venv/.lock-sha256" # last: without it the environment is built again
fi

# Copied, not built: building would download an unpinned build tool.
package=$venv/lib/python3.12/site-packages/eval_sandbox
replace_tree "$here/src/eval_sandbox" "$package"
"$venv/bin/python" -I -m compileall -q "$package"

cat >"$command.new" <<END
#!$venv/bin/python -I
import sys
from eval_sandbox.cli import main
sys.exit(main())
END
chmod 0755 "$command.new"
mv "$command.new" "$command"

# --- configuration ----------------------------------------------------------------------------------------------------

if [[ -z $config ]]; then
  install -m 0600 "$here/config.example.toml" "$ETC/config.toml"
  echo "Edit $ETC/config.toml, then run: sudo eval-sandbox apply"
  exit 0
fi
if [[ ! $config -ef $ETC/config.toml ]]; then
  install -m 0600 "$config" "$ETC/config.toml"
fi

close_window
trap - EXIT # exec would not run it
exec "$command" apply
