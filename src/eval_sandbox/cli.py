"""The command line. The module of a command is imported only when that command runs."""

import argparse
import signal
import sys
from collections.abc import Sequence
from pathlib import Path

from eval_sandbox import constants, rundir, system
from eval_sandbox.config import ConfigError


def main(argv: Sequence[str] | None = None) -> int:
    """Exit codes: 0 done, 1 failed, 2 invalid configuration or usage; `run` also has 3 for an incomplete run."""
    _end_on_signals()
    words = list(sys.argv[1:] if argv is None else argv)
    # Not left to argparse, whose treatment of "--" depends on the version of Python.
    cut = words.index("--") if "--" in words else len(words)
    words, agent_args = words[:cut], words[cut + 1 :]
    parser = _parser()
    options = parser.parse_args(words)
    if agent_args and options.command != "run":
        parser.error('only "run" takes arguments after "--"')
    try:
        return _execute(options, agent_args)
    except ConfigError as e:
        print(f"eval-sandbox: {e}", file=sys.stderr)
        print(f'Correct {constants.CONFIG_PATH}, then run "eval-sandbox apply".', file=sys.stderr)
        return 2
    except system.SandboxError as e:
        print(f"eval-sandbox: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("eval-sandbox: interrupted", file=sys.stderr)
        return 130


def _execute(options: argparse.Namespace, agent_args: list[str]) -> int:
    match options.command:
        case "apply":
            from eval_sandbox import apply

            return apply.command(options.check)
        case "update":
            from eval_sandbox import update

            return update.command()
        case "verify":
            from eval_sandbox import verify

            return verify.command()
        case "run":
            from eval_sandbox import supervisor

            return supervisor.run_command(options.harness, agent_args, options.workdir, options.max_runtime)
        case "stop":
            from eval_sandbox import supervisor

            return supervisor.stop_command()
        case "log":
            from eval_sandbox import timeline

            system.require_target()  # only root can read the logs
            return timeline.command(
                options.run,
                src=options.src,
                event=options.event,
                pid=options.pid,
                since=options.since,
                until=options.until,
                as_json=options.json,
            )
        case "sessions":
            from eval_sandbox import sessions

            system.require_target()
            return sessions.command(run_dir(options.run), options.out)
    raise AssertionError(options.command)


def run_dir(name: str) -> Path:
    path = Path(constants.LOG_ROOT, name)
    if not rundir.is_run_id(name) or not path.is_dir():
        raise system.SandboxError(f"no such run: {name} (see: ls {constants.LOG_ROOT})")
    return path


def _end_on_signals() -> None:
    """Let `finally` blocks run when the session is closed or the command is killed, so that the online window is closed
    and an SSH test is undone."""

    def end(number: int, _frame: object) -> None:
        # A second signal must not interrupt that. Not SIG_IGN, which the commands we start would inherit.
        for each in (signal.SIGHUP, signal.SIGTERM):
            signal.signal(each, lambda *_: None)
        raise SystemExit(128 + number)

    for each in (signal.SIGHUP, signal.SIGTERM):
        if signal.getsignal(each) is not signal.SIG_IGN:  # as under nohup
            signal.signal(each, end)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eval-sandbox", description="A contained, recorded VM for evaluating agents.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {constants.VERSION}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    p = commands.add_parser("apply", help=f"set the VM up as {constants.CONFIG_PATH} says")
    p.add_argument(
        "--check",
        action="store_true",
        help="only show what would change in files, packages and harnesses; change nothing",
    )
    commands.add_parser("update", help="upgrade Ubuntu and install the harnesses with a setup script again")
    commands.add_parser("verify", help="prove that containment and logging work, with a run of its own")

    p = commands.add_parser(
        "run",
        help="run an agent and record everything it does",
        usage="eval-sandbox run [-h] [--workdir DIR] [--max-runtime DURATION] HARNESS [-- ARG ...]",
        epilog='Everything after "--" is passed to the agent. Exit code 3: the run ended, but its logs are incomplete.',
    )
    p.add_argument("harness", metavar="HARNESS", help="a name from the configuration")
    p.add_argument("--workdir", metavar="DIR", help="a directory of which the agent gets a copy")
    p.add_argument("--max-runtime", metavar="DURATION", help='shorter than the configured limit, such as "90m"')
    commands.add_parser("stop", help="end the active run and complete its logs")

    p = commands.add_parser(
        "log",
        help="show the events of a run in time order",
        epilog="Order within a few milliseconds means nothing if the events come from different sources. TIME is UTC: "
        "HH:MM[:SS[.f]] or YYYY-MM-DDTHH:MM[:SS[.f]], with or without a Z at the end. Without a date, it means the "
        "first such time after the start of the run.",
    )
    p.add_argument("run", metavar="RUN", nargs="?", help="by default the newest")
    p.add_argument(
        "--src",
        metavar="SOURCE",
        action="append",
        default=[],
        help="run, host, net, dns, registry or llm; can be repeated",
    )
    p.add_argument("--event", metavar="PATTERN", help='such as "file.*"')
    p.add_argument("--pid", type=int, metavar="N", help="only events of this process")
    p.add_argument("--since", metavar="TIME", help="leave out earlier events")
    p.add_argument("--until", metavar="TIME", help="leave out later events")
    p.add_argument("--json", action="store_true", help="the events as they are stored, one per line")

    p = commands.add_parser(
        "sessions", help="rebuild the conversations with the model, and match tool calls to processes"
    )
    p.add_argument("run", metavar="RUN")
    p.add_argument("--out", metavar="DIR", type=Path, help="write the conversations there instead of a summary")
    return parser
