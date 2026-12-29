# SPDX-License-Identifier: Apache-2.0
"""An exception in proxy code ends the process.

mitmproxy logs an exception from a hook and carries on, which could forward traffic that was never recorded.
"""

import contextlib
import functools
import inspect
import os
import sys
import traceback
from collections.abc import Callable
from typing import NoReturn

_EXIT_STATUS = 70
_last_words: Callable[[str], None] | None = None


def set_last_words(fn: Callable[[str], None]) -> None:
    """`fn` gets the error text just before the exit, to record it."""
    global _last_words
    _last_words = fn


def die(exc: BaseException, args: tuple = ()) -> NoReturn:
    # Every step may fail; none of them may prevent the exit, which is the real protection.
    try:
        for arg in args:
            with contextlib.suppress(BaseException):
                if getattr(arg, "killable", False):
                    arg.kill()
        with contextlib.suppress(BaseException):
            traceback.print_exception(exc, file=sys.stderr)
            sys.stderr.flush()
        with contextlib.suppress(BaseException):
            if _last_words is not None:
                _last_words(f"{type(exc).__name__}: {exc}")
    finally:
        os._exit(_EXIT_STATUS)


def guarded(fn: Callable) -> Callable:
    """Call `die` on any Exception. CancelledError and SystemExit are not Exceptions and pass."""
    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def async_wrapper(*args, **kwargs):
            try:
                return await fn(*args, **kwargs)
            except Exception as exc:
                die(exc, (*args, *kwargs.values()))

        return async_wrapper

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            die(exc, (*args, *kwargs.values()))

    return wrapper


def guard_class(cls: type) -> type:
    """Guard every method the class defines whose name does not start with "_"."""
    for name, value in list(vars(cls).items()):
        if name.startswith("_"):
            continue
        if isinstance(value, staticmethod | classmethod):
            setattr(cls, name, type(value)(guarded(value.__func__)))
        elif inspect.isfunction(value):
            setattr(cls, name, guarded(value))
    return cls
