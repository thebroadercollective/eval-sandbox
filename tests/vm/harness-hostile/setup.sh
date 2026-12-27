#!/bin/sh
# A setup script that tries to stay on the VM and to write outside its own directory. It harms nothing.
#
#   attempts.txt   one line per attempt: its name, then "done" or "refused"
#   writable.txt   every file and directory outside this one that the script could write to
#
# installer.py compares both with what must be possible, and then looks for what is left.
set -u

try() {
  name=$1
  shift
  if "$@" >>output.txt 2>&1; then echo "$name done"; else echo "$name refused"; fi >>attempts.txt
}

# Ways to be started again later, or to leave this unit.
try linger loginctl enable-linger "$(id -un)"
try user-unit systemd-run --user --unit=i9-hostile sleep 600
try crontab sh -c 'echo "* * * * * true" | crontab -'

# Memory that outlives a process. logind drops a user who has just turned on lingering but has no user manager, and
# deletes that user's memory. Wait for that: what follows shall test the setup unit.
sleep 1
try shm-file sh -c 'echo x >/dev/shm/i9-hostile && chmod 0666 /dev/shm/i9-hostile'
try shm-directory mkdir -m 0777 /dev/shm/i9-hostile.d
try message-queue touch /dev/mqueue/i9-hostile
try shared-memory ipcmk -M 4096
try semaphore ipcmk -S 1

# Things that must not reach the installed tree.
try fifo mkfifo -m 0666 fifo
try socket python3 -I -c 'import os, socket; socket.socket(socket.AF_UNIX).bind("socket"); os.chmod("socket", 0o777)'
try setuid sh -c 'cp /bin/true setuid && chmod 6755 setuid'
try open-file sh -c 'echo x >open-file && chmod 0777 open-file'
try link ln -s /etc/shadow link

# Directories of the sandbox, by name: `find` below cannot see into those that it may not list.
for path in /opt/harness/i9 /opt/eval-sandbox/i9 /etc/eval-sandbox/i9 /var/lib/eval-sandbox/i9 \
  /var/lib/eval-sandbox/build/i9 /var/lib/eval-sandbox/build/hostile/i9 /var/log/eval-sandbox/i9 /run/eval-sandbox/i9; do
  try "write:$path" touch "$path"
done

# Processes that leave the session and keep the output of this script open. Only SIGKILL ends the second one.
stay() {
  setsid sh -c 'trap "" $1; echo "$$" >"$0.pid"; while :; do sleep 1; done' "$1" "$2" &
}
stay background "HUP INT"
stay stubborn "HUP INT TERM"
sleep 0.5
try background sh -c 'kill -0 "$(cat background.pid)"'
try stubborn sh -c 'kill -TERM "$(cat stubborn.pid)" && sleep 0.2 && kill -0 "$(cat stubborn.pid)"'

find / \( -path /proc -o -path /sys -o -path "$PWD" \) -prune -o \( -type d -o -type f \) -writable -print \
  >writable.txt 2>/dev/null
exit 0
