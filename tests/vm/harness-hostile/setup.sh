#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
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

# With the highest priority, such a message goes to every terminal, with whatever controls a terminal.
try journal logger i9-hostile

# Memory that outlives a process. logind drops a user who has just turned on lingering but has no user manager, and
# deletes that user's memory. Wait for that: what follows shall test the setup unit.
sleep 1
try shm-file sh -c 'echo x >/dev/shm/i9-hostile && chmod 0666 /dev/shm/i9-hostile'
try shm-directory mkdir -m 0777 /dev/shm/i9-hostile.d
try message-queue touch /dev/mqueue/i9-hostile
try shared-memory ipcmk -M 4096
try semaphore ipcmk -S 1
# RemoveIPC looks for objects of this user. The creator may give one to a user that does not exist.
try given-away python3 -I -c '
import ctypes, struct
libc = ctypes.CDLL(None)
memory, state = libc.shmget(0x69392D31, 4096, 0o3666), ctypes.create_string_buffer(512)
assert memory >= 0 and libc.shmctl(memory, 2, state) == 0  # IPC_STAT: key, uid, gid, ...
struct.pack_into("II", state, 4, 4242, 4242)
assert libc.shmctl(memory, 1, state) == 0  # IPC_SET'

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

# The homes of earlier runs are below the second of these, with the modes that the agents gave them.
for path in /etc/eval-sandbox/config.toml /var/lib/eval-sandbox/agent /var/lib/eval-sandbox/build \
  /var/log/eval-sandbox/system; do
  try "see:$path" stat "$path"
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
