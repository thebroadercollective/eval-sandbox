# SPDX-License-Identifier: Apache-2.0
"""The audit rules: what the kernel records about the agent."""

BACKLOG_LIMIT = 16384

ARCH_X86_64 = 0xC000003E
SYSCALLS = {
    "open": 2,
    "connect": 42,
    "bind": 49,
    "clone": 56,
    "fork": 57,
    "vfork": 58,
    "execve": 59,
    "truncate": 76,
    "rename": 82,
    "mkdir": 83,
    "rmdir": 84,
    "creat": 85,
    "link": 86,
    "unlink": 87,
    "symlink": 88,
    "mknod": 133,
    "exit_group": 231,
    "openat": 257,
    "mkdirat": 258,
    "mknodat": 259,
    "unlinkat": 263,
    "renameat": 264,
    "linkat": 265,
    "symlinkat": 266,
    "renameat2": 316,
    "execveat": 322,
    "io_uring_setup": 425,
    "clone3": 435,
    "openat2": 437,
}
_NAMES = {number: name for name, number in SYSCALLS.items()}

# Written exactly as `auditctl -l` prints them (system calls in the order of their numbers, then the filters, then the
# key), so that the loaded rules can be compared as text.
#
# - 0x400240 is O_CREAT | O_TRUNC | __O_TMPFILE; `&` matches if any of these bits is set.
# - exit_group never returns, so its record has no `success` field and a filter on it would never match.
# - A connect that does not block fails with EINPROGRESS, so failures are recorded too.
# - bind is a file rule because binding a unix socket creates a file.
# - The four calls that open a file are recorded also when they fail. The kernel first creates the file and then opens
#   it, and an agent can have the second step refused, for example by a Landlock ruleset of its own. No errno is left
#   out: which ones can come after the creation depends on the file system and the kernel.
# - PROCTITLE records must not be excluded: nothing else marks the end of an event (see records.py).
_RULES = """\
-a always,exit -F arch=b64 -S execve,execveat -F uid={uid} -F success=1 -F key=es-exec
-a always,exit -F arch=b64 -S clone,fork,vfork,clone3 -F uid={uid} -F success=1 -F key=es-proc
-a always,exit -F arch=b64 -S exit_group -F uid={uid} -F key=es-proc
-a always,exit -F arch=b64 -S bind,truncate,rename,mkdir,rmdir,link,unlink,symlink,mknod,mkdirat,mknodat,unlinkat,\
renameat,linkat,symlinkat,renameat2 -F uid={uid} -F success=1 -F key=es-file
-a always,exit -F arch=b64 -S creat,openat2 -F uid={uid} -F key=es-file
-a always,exit -F arch=b64 -S open -F a1&0x400240 -F uid={uid} -F key=es-file
-a always,exit -F arch=b64 -S openat -F a2&0x400240 -F uid={uid} -F key=es-file
-a always,exit -F arch=b64 -S connect -F uid={uid} -F key=es-net
-a always,exit -F arch=b64 -S io_uring_setup -F uid={uid} -F key=es-trip
-a always,exit -F arch=b32 -S all -F uid={uid} -F key=es-trip
"""


def rule_lines(uid: int) -> list[str]:
    """The lines that `auditctl -l` prints when our rules, and no others, are loaded."""
    return _RULES.format(uid=uid).splitlines()


def render_rules(uid: int) -> str:
    """The content of the only file in /etc/audit/rules.d."""
    control = ["-D", f"-b {BACKLOG_LIMIT}", "-f 1", "--backlog_wait_time 60000"]
    return "\n".join([*control, *rule_lines(uid)]) + "\n"


def syscall_name(audit_arch: int, number: int) -> str | None:
    """Name of a system call from the rules; None for any other, and for every 32-bit call."""
    return _NAMES.get(number) if audit_arch == ARCH_X86_64 else None
