"""`eval-sandbox apply`: brings the VM into the state that config.toml describes, and tells `run` whether it still is.

Every step looks at the real state and changes only what differs. So the answer to any failure is to correct the cause
and to run the same command again.

`applied.json` describes the state that was reached. It is deleted before the first change and written last, and
`live_problems` refuses every run without it. So no run can start on a VM that is only half set up.
"""

import difflib
import hashlib
import json
import os
import shutil
import time
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from eval_sandbox import config, constants, firewall, harness, provision, render, rundir, sshguard, system
from eval_sandbox.config import Config, ConfigError, Facts, Harness
from eval_sandbox.hostlog import rules
from eval_sandbox.render import GeneratedFile
from eval_sandbox.system import SandboxError


@dataclass(frozen=True)
class _Goal:
    """What the VM should be like, and what has to be installed for that."""

    cfg: Config
    config_hash: str | None
    facts: Facts
    files: tuple[GeneratedFile, ...]
    packages: list[str]
    harnesses: list[Harness]

    @property
    def paths(self) -> set[str]:
        return {file.path for file in self.files}


def command(check: bool) -> int:
    system.require_target()
    with system.lock():
        if check:
            _refuse_during_a_run()
            planned = _interrupted_work()
        else:
            clean_up()
            planned = []
        # Hashed before it is read: if someone saves the file in between, the hash is wrong and no run starts.
        config_hash = _file_hash(constants.CONFIG_PATH)
        cfg = config.load(constants.CONFIG_PATH)
        facts = host_facts(cfg)
        if firewall.live_hash() is None and (tables := firewall.foreign_tables()):
            raise SandboxError(f"another firewall is active ({', '.join(tables)}): eval-sandbox needs a clean VM")
        files = render.render_all(cfg, facts)
        with _staged(files) as staging:
            goal = _Goal(cfg, config_hash, facts, files, provision.missing_packages(cfg), harness.pending(cfg))
            planned += _planned_changes(goal)
            for line in planned:
                print(line)
            if check:
                if not planned:
                    print("No changes.")
                return 0
            with changing("apply") as log:
                _change(goal, staging, log)
            if not planned and not log.used:
                print("No changes.")
    if system.reboot_pending():
        print("Reboot the VM before the first run.")
    elif update_marker().exists():
        print('The last "eval-sandbox update" did not finish. Next: eval-sandbox update')
    else:
        print("Next: eval-sandbox verify")
    return 0


# --- before the first change ------------------------------------------------------------------------------------------


def clean_up() -> None:
    """Finish or undo what an interrupted command has left. The caller holds the lock."""
    from eval_sandbox import supervisor  # which imports this module

    _refuse_during_a_run()
    if finished := supervisor.recover():
        print(f"finished the interrupted run {finished}")
    try:
        if sshguard.abort_stale():
            print("cleaned up after an interrupted SSH test")
    except SandboxError as e:
        raise SandboxError(
            f"an interrupted SSH test could not be undone: {e}\n"
            'Reboot the VM, which brings the previous settings back, then run "eval-sandbox apply".'
        ) from e
    if firewall.window_open():
        firewall.close_window()
        print("closed the online window of an interrupted command")


def _refuse_during_a_run() -> None:
    if system.run_active():
        raise SandboxError('a run is active: wait for it or use "eval-sandbox stop"')


def _interrupted_work() -> list[str]:
    """What `clean_up` would do."""
    work = [f"finish the interrupted run {directory.name}" for directory in rundir.unfinished()]
    if Path(constants.RUNTIME, "trial").exists():
        work.append("clean up after an interrupted SSH test")
    if firewall.window_open():
        work.append("close the online window of an interrupted command")
    return work


def host_facts(cfg: Config) -> Facts:
    """The facts, once the configuration is known to fit this VM."""
    facts = provision.gather_facts(cfg)
    if problems := config.check_host(cfg, facts):
        raise ConfigError(problems)
    return facts


@contextmanager
def _staged(files: Sequence[GeneratedFile]) -> Iterator[Path]:
    """A directory with the files that Ubuntu's own programs can check, once they have accepted them."""
    staging = Path(constants.RUNTIME, "staging")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(mode=0o700, parents=True)
    try:
        units = []
        for file in files:
            directory, name = os.path.split(file.path)
            if file.action == "firewall" or directory.endswith("/systemd/system"):
                (staging / name).write_text(file.text, encoding="utf-8")
            if directory.endswith("/systemd/system"):
                units.append(str(staging / name))
        dropin = staging / os.path.basename(sshguard.SSHD_DROPIN)
        (staging / "sshd_config").write_text(sshguard.sshd_config(dropin), encoding="utf-8")
        try:
            firewall.check(staging / "nftables.nft")
            sshguard.check_sshd(staging / "sshd_config")
            # Without the last option it reports errors, but always exits with 0.
            system.run(["systemd-analyze", "verify", "--man=no", "--recursive-errors=no", *units])
        except SandboxError as e:
            raise SandboxError(f"the generated files are not valid, nothing was changed: {e}") from e
        yield staging
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _planned_changes(goal: _Goal) -> list[str]:
    """What will change in files, packages and harnesses. A user, volume or setting that somebody changed by hand is
    found, repaired and reported only by the steps themselves."""
    lines = []
    applied = _applied()
    if applied is None:
        lines.append("The sandbox is not set up, or the last setup did not finish: every step will be done.")
    elif applied["config"] != goal.config_hash:
        lines.append("config.toml has changed since the last apply.")
    for file in goal.files:
        old = _text(file.path)
        if old != file.text:
            before = "/dev/null" if old is None else file.path
            lines += difflib.unified_diff(
                (old or "").splitlines(), file.text.splitlines(), before, file.path, lineterm=""
            )
    lines += [f"remove {path}" for path in _stale(goal) + _other_audit_rules()]
    installed = system.installed_packages()
    if unwanted := [name for name in config.REMOVED_PACKAGES if name in installed]:
        lines.append(f"remove packages: {', '.join(unwanted)}")
    if goal.packages:
        lines.append(f"install packages: {', '.join(goal.packages)}")
    lines += [f'set up harness "{h.name}"' for h in goal.harnesses]
    return lines


# --- the changes ------------------------------------------------------------------------------------------------------


class Log:
    """What a command changes, on the terminal and in a file. There is no file if nothing is written to it."""

    def __init__(self, name: str) -> None:
        self.used = False
        self._path = f"{constants.LOG_ROOT}/system/{name}-{time.strftime('%Y%m%dt%H%M%Sz', time.gmtime())}.log"
        self._mounted = False
        self._early: list[str] = []  # lines from before the log volume was mounted
        self._file: IO[str] | None = None

    def say(self, lines: Iterable[str]) -> None:
        for line in lines:
            print(line, flush=True)
            self.write(line + "\n")

    def write(self, text: str) -> None:
        """Into the file only."""
        self.used = True
        if self._mounted:
            self.file.write(text)
            self.file.flush()
        else:
            self._early.append(text)

    def volume_is_mounted(self) -> None:
        self._mounted = True
        if self._early:
            self.file.flush()

    @property
    def file(self) -> IO[str]:
        """For the output of commands. Needs the log volume."""
        if self._file is None:
            self._file = open(os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "w", encoding="utf-8")
            self._file.writelines(self._early)
        return self._file

    def close(self) -> None:
        if self._file is not None:
            self._file.close()


@contextmanager
def changing(name: str) -> Iterator[Log]:
    """Around everything that `eval-sandbox <name>` changes. A failure also says what it means and what to do."""
    log = Log(name)
    try:
        try:
            yield log
        except (KeyboardInterrupt, SandboxError, OSError) as e:
            reason = "interrupted" if isinstance(e, KeyboardInterrupt) else str(e)
            if _applied() is None or update_marker().exists():
                hint = (
                    f'No run can start until "eval-sandbox {name}" has finished: correct the cause, then run it again.'
                )
            else:
                hint = (
                    f'Nothing was changed, runs are possible. Correct the cause, then run "eval-sandbox {name}" again.'
                )
            raise SandboxError(f"{reason}\n{hint}") from e
    except BaseException as e:
        with suppress(OSError):  # the volume may be full, which must not hide the reason
            log.write(f"{type(e).__name__}: {e}\n")
        raise
    finally:
        with suppress(OSError):
            log.close()


def _change(goal: _Goal, staging: Path, log: Log) -> None:
    """The order matters: the firewall is in force before anything goes online, and setup scripts run behind it."""
    cfg, facts = goal.cfg, goal.facts
    before = _applied()
    _applied_file().unlink(missing_ok=True)

    log.say(provision.ensure_users())
    log.say(provision.ensure_directories())
    # Before the first of these files is written: if this is interrupted, the next call still knows all of them.
    _remember(goal.paths | _remembered())
    log.say(provision.ensure_volumes(cfg, facts))
    log.volume_is_mounted()
    log.say(provision.ensure_ca())
    log.say(provision.harden(cfg, facts))
    log.say(_apply_firewall(goal, staging))
    log.say(_write_files(goal, interrupted=before is None))

    scripted = [h for h in goal.harnesses if h.setup is not None]
    if goal.packages or scripted:
        with firewall.online_window():
            if goal.packages:
                provision.install_packages(goal.packages, log.file)
                log.say([f"installed packages: {', '.join(goal.packages)}"])
            for h in scripted:
                firewall.open_window()  # each one gets the full time
                install_harness(h, log)
    for h in goal.harnesses:
        if h.setup is None:
            install_harness(h, log)
    log.say(harness.prune(cfg))

    _remember(goal.paths)
    provision.save_facts(facts)
    after = {"config": goal.config_hash, "files": {file.path: _hash(file.text.encode()) for file in goal.files}}
    # What `run` would refuse must not be called finished.
    if problems := _differences(after) + _harness_problems(cfg):
        raise SandboxError("the VM is still not in the expected state:\n" + "\n".join(problems))
    unchanged = before is not None and (before["config"], before["files"]) == (after["config"], after["files"])
    after["time"] = before.get("time") if unchanged else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    system.write_file(_applied_file(), json.dumps(after, indent=2) + "\n", mode=0o600)


def _apply_firewall(goal: _Goal, staging: Path) -> list[str]:
    """Load the rules. If they could lock the owner out, only after a new SSH login has proved that they do not."""
    boot_file = f"{constants.GENERATED}/nftables.nft"
    files = {file.path: file for file in goal.files if file.action == "firewall"}
    dropins = [files[sshguard.SSHD_DROPIN], files[sshguard.NFTABLES_DROPIN]]
    candidate = sshguard.Candidate(files[boot_file].text, *(f.text for f in dropins), goal.facts.admin_user)
    key = sshguard.guard_key(goal.cfg, candidate)
    if sshguard.needed(key) or any(_text(file.path) != file.text for file in dropins):
        login = sshguard.trial(candidate)
        sshguard.persist(candidate, key)
        return [f"the login of {login} proved the new firewall and SSH settings: they are kept"]

    staged = staging / "nftables.nft"
    if firewall.live_hash() == firewall.file_hash(staged) == firewall.file_hash(boot_file):
        return []
    # In this order, a file that does not load never becomes the one that is loaded at boot.
    firewall.load(staged)
    provision.write_generated([files[boot_file]])
    return ["loaded the new firewall rules"]


def _write_files(goal: _Goal, interrupted: bool) -> list[str]:
    """Write the remaining files, delete those that are no longer needed, and make systemd and the kernel read them.

    An interrupted call may have written files whose action it did not reach, so after one, every action is repeated.
    """
    changes = []
    actions = {"daemon-reload", "audit-rules"} if interrupted else set()
    for file in goal.files:
        if written := provision.write_generated([file]):
            changes += written
            actions.add(file.action)
    for path in _stale(goal):
        os.unlink(path)
        changes.append(f"removed {path}")
        actions.add("daemon-reload")
    if "daemon-reload" in actions:
        system.run(["systemctl", "daemon-reload"])
    return changes + load_audit_rules(force="audit-rules" in actions)


def load_audit_rules(force: bool = False) -> list[str]:
    """Make our rules the only ones, on disk and in the kernel."""
    others = _other_audit_rules()
    for path in others:
        os.unlink(path)
    if not others and not force and _audit_rules_are_live():
        return []
    system.run(["augenrules", "--load"])
    return [*(f"removed {path}" for path in others), "loaded the audit rules"]


def _other_audit_rules() -> list[str]:
    """augenrules joins every file in the directory, and the settings of the last one win."""
    ours = Path(render.AUDIT_RULES)
    return [str(path) for path in sorted(ours.parent.glob("*.rules")) if path != ours]


def _audit_rules_are_live() -> bool:
    from eval_sandbox import supervisor

    status = supervisor.audit_status()
    return (status.get("backlog_limit"), status.get("failure")) == (rules.BACKLOG_LIMIT, 1) and (
        system.run(["auditctl", "-l"]).stdout.splitlines() == rules.rule_lines(constants.UIDS["agent"])
    )


def install_harness(h: Harness, log: Log) -> None:
    log.say([f'setting up harness "{h.name}"'])
    harness.install(h, log.file)


# --- is the VM in the state that `apply` left? ------------------------------------------------------------------------


def live_problems(cfg: Config) -> list[str]:
    """Why no run may start now, with what to do about it. Empty if the VM is as the last `apply` left it."""
    problems = state_problems()
    if update_marker().exists():
        problems.append('the last "eval-sandbox update" did not finish: run "eval-sandbox update" again')
    return problems + _harness_problems(cfg)


def state_problems() -> list[str]:
    """The same without the harnesses and an unfinished update, which `update` itself puts right."""
    applied = _applied()
    if applied is None:
        return ['the sandbox is not set up: run "eval-sandbox apply"']
    return _differences(applied)


def _differences(applied: dict) -> list[str]:
    problems = []
    if _file_hash(constants.CONFIG_PATH) != applied["config"]:
        problems.append('config.toml has changed since the last apply: run "eval-sandbox apply"')
    for path, expected in applied["files"].items():
        actual = _file_hash(path)
        if actual != expected:
            what = "is missing" if actual is None else "was changed by hand"
            problems.append(f'{path} {what}: run "eval-sandbox apply"')
    live = firewall.live_hash()
    if live is None or live != firewall.file_hash(f"{constants.GENERATED}/nftables.nft"):
        problems.append('the active firewall is not the generated one: run "eval-sandbox apply"')
    if firewall.window_open():
        problems.append('an online window is open: run "eval-sandbox apply", which closes it')
    for name, expected in _kernel_settings().items():
        actual = _text(f"{system.PROC}/sys/{name.replace('.', '/')}")
        if actual is None or actual.strip() != expected:
            state = "missing" if actual is None else actual.strip()
            problems.append(f'{name} is {state}, expected {expected}: run "eval-sandbox apply"')
    for path in (constants.LOG_ROOT, constants.AGENT_DATA):
        if not os.path.ismount(path):
            problems.append(f'{path} is not mounted: run "eval-sandbox apply"')
    return problems


def _kernel_settings() -> dict[str, str]:
    lines = [line.partition("=") for line in render.fill("sysctl.conf").splitlines() if not line.startswith("#")]
    return {name.strip(): value.strip() for name, _, value in lines}


def _harness_problems(cfg: Config) -> list[str]:
    try:
        pending = harness.pending(cfg)
    except SandboxError as e:
        return [f'{e}: correct this, then run "eval-sandbox apply"']
    return [
        f'harness "{h.name}" is not installed, or its source has changed: run "eval-sandbox apply"' for h in pending
    ]


# --- what is remembered -----------------------------------------------------------------------------------------------


def update_marker() -> Path:
    """Exists while `update` changes the system."""
    return Path(constants.STATE, "updating")


def _applied_file() -> Path:
    return Path(constants.GENERATED, "applied.json")


def _applied() -> dict | None:
    """The hash of config.toml, and path and hash of each generated file. None if the last `apply` did not finish."""
    try:
        applied = json.loads(_applied_file().read_bytes())
    except (FileNotFoundError, ValueError):
        return None
    complete = isinstance(applied, dict) and "config" in applied and isinstance(applied.get("files"), dict)
    return applied if complete else None


def _stale(goal: _Goal) -> list[str]:
    """Files that an earlier configuration needed and this one does not."""
    return [path for path in sorted(_remembered() - goal.paths) if os.path.lexists(path)]


def _remembered() -> set[str]:
    """Every generated file that may exist. `applied.json` cannot tell: after an interrupted `apply` it is gone."""
    try:
        return set(json.loads(_files_file().read_bytes()))
    except FileNotFoundError:
        return set()


def _remember(paths: set[str]) -> None:
    system.write_file(_files_file(), json.dumps(sorted(paths), indent=2) + "\n", mode=0o600)


def _files_file() -> Path:
    return Path(constants.GENERATED, "files.json")


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_hash(path: str) -> str | None:
    try:
        return _hash(Path(path).read_bytes())
    except FileNotFoundError:
        return None


def _text(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None
