# -*- coding: utf-8 -*-

import contextvars
import sys
from typing import TYPE_CHECKING, Generic, TypeVar

if TYPE_CHECKING:
    from types import TracebackType

__all__ = ['scoped_set', 'THREAD_INHERIT_CONTEXT']

_T = TypeVar('_T')

if sys.version_info >= (3, 14):
    # NOTE: From 3.14 the token a set returns is its own context manager, so the set
    # itself is the helper, adding no frame where a layer is built (#4277).
    scoped_set = contextvars.ContextVar.set
else:
    class scoped_set(Generic[_T]):  # pylint: disable=invalid-name
        """A 3.14 token for 3.11 to 3.13: set at the call, reset on leaving the block (:issue:`4277`)."""

        __slots__ = ('_var', '_token')

        def __init__(self, var: 'contextvars.ContextVar[_T]', value: '_T') -> 'None':
            self._var = var
            self._token = var.set(value)

        def __enter__(self) -> 'contextvars.Token[_T]':
            return self._token

        def __exit__(self, exc_type: 'type[BaseException] | None', exc_value: 'BaseException | None',
                     traceback: 'TracebackType | None') -> 'None':
            self._var.reset(self._token)


if sys.version_info >= (3, 14):
    # NOTE: From 3.14, ``-X thread_inherit_context``, on by default on a free-threaded build, starts a
    # new thread in a copy of its starter's context; below it, a thread starts in an empty one (#4402).
    THREAD_INHERIT_CONTEXT = bool(sys.flags.thread_inherit_context)  # novermin
else:
    THREAD_INHERIT_CONTEXT = False


# PyPy 8.0 binds ``NoneType`` in ``builtins``, so aenum 3.1.17's ``_common``,
# which binds its own only on a ``NameError``, binds none, and importing aenum
# fails with ``AttributeError: module 'aenum._common' has no attribute
# 'NoneType'`` (#1958). ``aenum._common`` stays in ``sys.modules``, so binding the
# name there and importing again completes it. This module is imported before
# any pcapkit module that imports aenum.
if sys.implementation.name == 'pypy':
    try:
        import aenum  # pylint: disable=unused-import
    except AttributeError:
        sys.modules['aenum._common'].NoneType = type(None)  # type: ignore[attr-defined]
        import aenum  # pylint: disable=unused-import
