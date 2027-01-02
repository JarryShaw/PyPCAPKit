# -*- coding: utf-8 -*-

from __future__ import annotations

import contextvars
import decimal
import enum
import sys
from typing import TYPE_CHECKING, Generic, TypeVar

if TYPE_CHECKING:
    from contextlib import AbstractContextManager
    from types import TracebackType
    from typing import Any

__all__ = ['scoped_set', 'THREAD_INHERIT_CONTEXT', 'StrEnum', 'IntEnum', 'IntFlag', 'localcontext', 'add_note']

_T = TypeVar('_T')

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

# Vermin cannot see that the ``else`` branch of a version guard never runs on the
# older interpreter, so each such line it would flag carries ``# novermin``, per
# line rather than ``lax`` mode, which would also hide an unguarded use.
#
# 3.10's ``enum`` has no ``StrEnum`` (#4493).
if sys.version_info < (3, 11):
    class StrEnum(str, enum.Enum):
        """:class:`enum.StrEnum` for 3.10 (:issue:`4493`).

        A member is its :class:`str` value: :func:`str` and :func:`format` give
        that value, and :class:`enum.auto` the member's lower-cased name.

        .. versionchanged:: 1.13.0

           A port of the standard library's class rather than |aenum|_'s, so it
           takes :class:`enum.auto` (:issue:`4493`).

        """

        # NOTE: ``__new__`` and ``_generate_next_value_`` are CPython 3.11.15's
        # ``Lib/enum.py``, verbatim; ``__str__`` and ``__format__`` are what its
        # ``ReprEnum`` gives a ``str`` mix-in.
        # pylint: disable=bad-docstring-quotes,consider-using-f-string,docstring-first-line-empty,no-self-argument

        def __new__(cls, *values):
            "values must already be of type `str`"
            if len(values) > 3:
                raise TypeError('too many arguments for str(): %r' % (values, ))
            if len(values) == 1:
                # it must be a string
                if not isinstance(values[0], str):
                    raise TypeError('%r is not a string' % (values[0], ))
            if len(values) >= 2:
                # check that encoding argument is a string
                if not isinstance(values[1], str):
                    raise TypeError('encoding must be a string, not %r' % (values[1], ))
            if len(values) == 3:
                # check that errors argument is a string
                if not isinstance(values[2], str):
                    raise TypeError('errors must be a string, not %r' % (values[2]))
            value = str(*values)
            member = str.__new__(cls, value)
            member._value_ = value
            return member

        __str__ = str.__str__
        __format__ = str.__format__

        def _generate_next_value_(name, start, count, last_values):
            """
            Return the lower-cased version of the member name.
            """
            return name.lower()
else:
    from enum import StrEnum  # novermin

# 3.10's ``enum.IntEnum`` gives a member's ``str()`` as ``'Class.NAME'``, where
# 3.11's gives its value (#4493).
if sys.version_info < (3, 11):
    class IntEnum(enum.IntEnum):
        """:class:`enum.IntEnum` as 3.11 has it, for 3.10 (:issue:`4493`).

        :func:`str` and :func:`format` give a member's :class:`int` value, where
        3.10's give ``'Class.NAME'`` and the value respectively.

        .. versionadded:: 1.13.0

        """

        # NOTE: What 3.11's ``ReprEnum`` gives an ``int`` mix-in: CPython's
        # ``int.__str__`` is ``object.__str__``, which reads ``__repr__``.
        __str__ = int.__repr__
        __format__ = int.__format__
else:
    from enum import IntEnum

# 3.10's ``enum.IntFlag`` names no composite and gives its members in reverse, so
# below 3.11 it is aenum's, which a PyPy 3.10 imports only after the fix above (#4493).
if sys.version_info < (3, 11):
    import aenum

    class IntFlag(aenum.IntFlag):
        """:class:`enum.IntFlag` for 3.10, as |aenum|_ has it (:issue:`4493`).

        A composite value's :attr:`~enum.Enum.name` and :func:`repr` are
        3.11's, as ``'A|C'`` and ``<Bits.A|C: 5>``, where 3.10's
        :class:`enum.IntFlag` gives :data:`None` and the members in reverse,
        bar a case below. For a class ``C``, with HTTP/2's ``HEADERS`` flags
        (bits 0, 2, 3 and 5) where a bullet names them, it differs from 3.11's
        in ways that include these:

        * A negative value from ``-64`` to ``-1``, 64 being the power of two
          above ``C``'s highest bit, keeps only its members' bits, and so does
          ``~`` of a value from 0 to 63: ``~C.END_STREAM`` is 44 and ``C(-1)``
          is 45, where 3.11's are 62 and 63.
        * ``C(0) in value`` is :data:`False`, where 3.11's is :data:`True`. An
          :class:`int`, such as another class's :class:`int` member, ``in`` a
          value gives a :class:`bool`, where 3.11's raises :exc:`TypeError`.
        * ``x in C`` is :data:`True` for a value of ``C`` that is not a member,
          such as a composite, a zero or an undeclared bit, and for another
          class's :class:`int` member whose value ``C`` already holds, as a
          member's or one built before, where 3.11's is :data:`False`. For an
          object that is not an enum member, such as an :class:`int`, a
          :class:`str` or :data:`None`, it gives a :class:`bool`, where 3.11's
          raises :exc:`TypeError`.
        * ``C['END_STREAM|PADDED']``, or any other member names joined by
          ``|``, gives their value, where 3.11's raises :exc:`KeyError`. A
          hashable key that is not a :class:`str` raises :exc:`KeyError` only
          if ``'|' in key`` is :data:`False`, as for a :class:`tuple` of names,
          where 3.11's always does: ``C[1]`` and ``C[None]`` raise
          :exc:`TypeError`.
        * Calling a class with no members gives a value for an :class:`int`, as
          ``E(0)`` gives ``<E: 0>``, and raises :exc:`ValueError` otherwise,
          where 3.11's always raises :exc:`TypeError`.
        * A member set to ``enum.auto()`` raises :exc:`TypeError` as the class
          is created, where 3.11's takes it. |aenum|_'s ``auto()`` works.
        * The name and :func:`repr` of a value holding a bit that no single-bit
          member has include a member of several bits only if it shares no bit
          with a single-bit member, with the rest as a number, where 3.11's
          include every member of several bits the value holds: with members
          ``A = 1`` and ``AC = 5``, ``C(7)`` is named ``'A|6'``, where 3.11's
          is ``'A|AC|2'``.
        * Iterating a value skips each bit that only members of several bits
          have, where 3.11's gives ``C(bit)`` for it once that value has been
          built, and :data:`None` before.
        * A class is not a subclass of :class:`enum.IntFlag`, though it is of
          :class:`enum.Flag` and :class:`int`.
        * A class's :func:`repr` is ``<aenum 'C'>`` and its ``__members__`` an
          :class:`~collections.OrderedDict`, where 3.11's are ``<flag 'C'>``
          and a :class:`types.MappingProxyType`.

        .. versionadded:: 1.13.0

        """
else:
    from enum import IntFlag

# 3.10's ``decimal.localcontext`` takes no keyword attributes (#4493).
if sys.version_info < (3, 11):
    # The keywords 3.11's ``decimal.localcontext`` takes, each an attribute of the copy.
    _CONTEXT_ATTRIBUTES = frozenset({'prec', 'Emin', 'Emax', 'capitals', 'clamp', 'rounding', 'flags', 'traps'})

    def localcontext(ctx: decimal.Context | None = None,
                     **kwargs: Any) -> AbstractContextManager[decimal.Context]:
        """:func:`decimal.localcontext` for 3.10, taking 3.11's keyword attributes (:issue:`4493`).

        Args:
            ctx: Context the block runs in a copy of; the current one if :data:`None`.
            **kwargs: Attributes set on the copy: ``prec``, ``rounding``, ``Emin``,
                ``Emax``, ``capitals``, ``clamp``, and ``flags`` and ``traps`` as a
                dict of every signal.

        Returns:
            The context manager :func:`decimal.localcontext` returns for that copy.

        Raises:
            TypeError: If a keyword names no attribute. An invalid value raises
                here too, as setting it on a :class:`decimal.Context` does.

        .. versionchanged:: 1.13.0

           Copies the context and sets the keyword attributes at the call rather
           than on entering the block, so the block runs in the context as it was
           at the call, and an unknown or invalid attribute raises there, an
           unknown one as :exc:`TypeError` rather than :exc:`AttributeError`
           (:issue:`4493`).

        """
        # NOTE: CPython 3.11.15's ``Lib/_pydecimal.py``, which PyPy's ``decimal`` is, with
        # the copy made here: the C ``localcontext`` also keeps an attribute given as
        # ``None`` and takes a signal list, but the pure-Python one refuses both.
        if ctx is None:
            ctx = decimal.getcontext()
        local = ctx.copy()
        for key, value in kwargs.items():
            if key not in _CONTEXT_ATTRIBUTES:
                raise TypeError(f"'{key}' is an invalid keyword argument for this function")
            setattr(local, key, value)
        return decimal.localcontext(local)
else:
    from decimal import localcontext

# 3.10's ``BaseException`` has no ``add_note`` (#4493).
if sys.version_info < (3, 11):
    def add_note(exc: BaseException, note: str) -> None:
        """:meth:`BaseException.add_note` for 3.10, called as ``add_note(exc, note)`` (:issue:`4493`).

        Args:
            exc: Exception to annotate.
            note: Note appended to ``exc.__notes__``, which is created if missing.

        Raises:
            TypeError: If ``note`` is not a :class:`str`, or ``exc.__notes__`` is not a
                :class:`list`.

        Note:
            3.10's :mod:`traceback` prints no ``__notes__``, so a note is kept on
            the exception but is not shown when it is printed.

        .. versionadded:: 1.13.0

        """
        if not isinstance(note, str):
            raise TypeError(f"note must be a str, not '{type(note).__name__}'")
        try:
            notes = exc.__notes__
        except AttributeError:
            notes = exc.__notes__ = []
        if not isinstance(notes, list):
            raise TypeError('Cannot add note: __notes__ is not a list')
        notes.append(note)
else:
    add_note = BaseException.add_note  # novermin

# From 3.14 the token a set returns is its own context manager, so the set itself
# is the helper, adding no frame where a layer is built (#4277).
if sys.version_info < (3, 14):
    class scoped_set(Generic[_T]):  # pylint: disable=invalid-name
        """A 3.14 token for 3.11 to 3.13: set at the call, reset on leaving the block (:issue:`4277`)."""

        __slots__ = ('_var', '_token')

        def __init__(self, var: contextvars.ContextVar[_T], value: _T) -> None:
            self._var = var
            self._token = var.set(value)

        def __enter__(self) -> contextvars.Token[_T]:
            return self._token

        def __exit__(self, exc_type: type[BaseException] | None, exc_value: BaseException | None,
                     traceback: TracebackType | None) -> None:
            self._var.reset(self._token)
else:
    scoped_set = contextvars.ContextVar.set

# From 3.14, ``-X thread_inherit_context``, on by default on a free-threaded build,
# starts a new thread in a copy of its starter's context; below it, a thread
# starts in an empty one (#4402).
if sys.version_info < (3, 14):
    THREAD_INHERIT_CONTEXT = False
else:
    THREAD_INHERIT_CONTEXT = bool(sys.flags.thread_inherit_context)  # novermin
