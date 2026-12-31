# -*- coding: utf-8 -*-
"""Keyword Aliases
=====================

.. module:: pcapkit.utilities.functools

:mod:`pcapkit.utilities.functools` holds :func:`keyword_aliases`, which lets a
function take some of its keywords under other names as well. A builder of
:mod:`pcapkit.protocols` takes through it the names its data model gives the
fields it builds from, so a rebuild from a parsed model's fields, or from its
``to_dict()``, keeps them (:issue:`3602`). A protocol's
:attr:`~pcapkit.protocols.protocol.ProtocolBase.__rebuild_aliases__` takes the same
syntax, which :func:`check_aliases` checks and :func:`apply_aliases` follows.

.. versionadded:: 1.10.1

"""
import collections.abc
import functools
import types
from typing import TYPE_CHECKING

from pcapkit.utilities.exceptions import UnexpectedKeyword

if TYPE_CHECKING:
    from typing import Any, Callable, Collection, Mapping, MutableMapping, TypeVar

    _FT = TypeVar('_FT', bound=Callable[..., Any])

__all__ = ['apply_aliases', 'check_aliases', 'keyword_aliases']


def keyword_aliases(aliases: 'Mapping[str, str | tuple[str, Callable[[Any], Any]] | Mapping[str, str]]', /, *,
                    overrides: 'Collection[str]' = ()) -> 'Callable[[_FT], _FT]':
    """Have a function take some of its keywords under other names as well.

    The decorated function is called with each value given under one of the
    ``aliases`` moved to the keyword it stands for, so its own signature, which
    :func:`functools.wraps` keeps, names none of them. As :func:`functools.wraps`
    records the function in ``__wrapped__``, the decorated function records its
    aliases, those of a function it wraps included, in ``__keyword_aliases__``,
    a read-only mapping, for a check of the keywords given it to take them.

    Args:
        aliases: Each other name, mapped to the keyword it stands for, or to that
            keyword and a function converting the value. A name may map to the
            keywords that the keys of a mapping given under it stand for, which
            spreads the mapping over them, as a data model's nested flags are,
            and drops a key the map does not name, which the keyword check of
            a protocol's builder refuses first unless the data model nested
            under the name defines it (:issue:`3626`); a value given under it
            that is no mapping is passed on as it is.
        overrides: Aliases whose value replaces the keyword's rather than clashes
            with it, as the exact value a data model derives the keyword's from.

    Returns:
        The decorator. A call of the decorated function giving a keyword under
        two of its names, unless the alias is one of ``overrides``, raises
        :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`, a
        :exc:`TypeError` as an argument given twice is.

    """
    def decorator(func: '_FT') -> '_FT':
        @functools.wraps(func)
        def wrapper(*args: 'Any', **kwargs: 'Any') -> 'Any':
            apply_aliases(aliases, kwargs, func=func, overrides=overrides)
            return func(*args, **kwargs)
        wrapper.__keyword_aliases__ = types.MappingProxyType(  # type: ignore[attr-defined]
            {**getattr(func, '__keyword_aliases__', {}), **aliases})
        return wrapper  # type: ignore[return-value]
    return decorator


def check_aliases(aliases: 'Mapping[str, Any]', /, *, owner: 'str', skip: 'bool' = False) -> 'frozenset[str]':
    """Check a table of aliases given all at once, as a rebuild gives a data model's fields.

    Args:
        aliases: The table, in the syntax of :func:`keyword_aliases`.
        owner: What declares the table, for the error message.
        skip: If an entry may be :obj:`None`, standing for no keyword.

    Returns:
        Every keyword an entry stands for.

    Raises:
        UnexpectedKeyword: If ``aliases`` is no mapping, a name is no :obj:`str`, an
            entry is none that :func:`keyword_aliases` takes, or two entries stand
            for one keyword, two names of one argument when both are given.

    .. versionadded:: 1.13.0

    """
    if not isinstance(aliases, collections.abc.Mapping):
        raise UnexpectedKeyword(f'{owner}: aliases must be a mapping, not {type(aliases).__name__}')
    named = {}  # type: dict[str, str]
    for alias, target in aliases.items():
        if not isinstance(alias, str):
            raise UnexpectedKeyword(f'{owner}: alias {alias!r} is no name')
        if skip and target is None:
            continue
        spread = target.items() if isinstance(target, collections.abc.Mapping) else [('', target)]
        for key, value in spread:
            name = f'{alias}.{key}' if key else alias
            if not isinstance(key, str):
                raise UnexpectedKeyword(f'{owner}: alias {name!r} is no name')
            keyword = _split(owner, name, value)[0]
            if keyword in named:
                raise UnexpectedKeyword(f'{owner}: {named[keyword]!r} and {name!r} both stand for {keyword!r}, '
                                        'two names of one argument')
            named[keyword] = name
    return frozenset(named)


def apply_aliases(aliases: 'Mapping[str, Any]', kwargs: 'MutableMapping[str, Any]', /, *,
                  func: 'Callable[..., Any]', overrides: 'Collection[str]' = ()) -> 'None':
    """Move each value given under one of ``aliases`` to the keyword it stands for, in place.

    Args:
        aliases: As for :func:`keyword_aliases`.
        kwargs: Keywords given, which this moves the values of.
        func: Function the keywords are for, for the error message.
        overrides: As for :func:`keyword_aliases`.

    Raises:
        UnexpectedKeyword: If a keyword is given under two of its names, unless the
            alias is one of ``overrides``.

    .. versionadded:: 1.13.0

    """
    for alias, target in aliases.items():
        if alias not in kwargs:
            continue
        if not isinstance(target, collections.abc.Mapping):
            _move(func, kwargs, alias, target, kwargs.pop(alias), overrides)
        elif isinstance(kwargs[alias], collections.abc.Mapping):
            for key, value in kwargs.pop(alias).items():
                if key in target:
                    _move(func, kwargs, f'{alias}.{key}', target[key], value, overrides)


def _split(owner: 'str', alias: 'str', target: 'Any') -> 'tuple[str, Callable[[Any], Any] | None]':
    """Read an entry that stands for one keyword.

    Args:
        owner: What declares the entry, for the error message.
        alias: Name the entry is for.
        target: The keyword, or that keyword and a function converting the value.

    Returns:
        The keyword, and the function converting the value or :obj:`None`.

    Raises:
        UnexpectedKeyword: If ``target`` is neither.

    """
    if isinstance(target, str):
        return target, None
    if isinstance(target, tuple) and len(target) == 2 and isinstance(target[0], str) and callable(target[1]):
        return target[0], target[1]
    raise UnexpectedKeyword(f'{owner}: alias {alias!r} stands for {target!r}, '
                            'which is no keyword, nor a keyword and a function')


def _move(func: 'Callable[..., Any]', kwargs: 'MutableMapping[str, Any]', alias: 'str',
          target: 'str | tuple[str, Callable[[Any], Any]]', value: 'Any', overrides: 'Collection[str]') -> 'None':
    """Give the value of an alias to the keyword it stands for.

    Args:
        func: Function the keywords are for, for the error message.
        kwargs: Keywords given.
        alias: Name the value was given under, as ``flags.req`` for a key of a
            mapping.
        target: Keyword ``alias`` stands for, or that keyword and a function
            converting the value.
        value: Value given under ``alias``.
        overrides: Aliases whose value replaces the keyword's rather than
            clashes with it.

    Raises:
        UnexpectedKeyword: If the keyword is given as well, and ``alias`` is
            none of ``overrides``.

    """
    keyword, convert = _split(f'{func.__qualname__}()', alias, target)
    if keyword in kwargs and alias not in overrides:
        raise UnexpectedKeyword(f'{func.__qualname__}() got both {keyword!r} and {alias!r}, '
                                'two names of one argument')
    kwargs[keyword] = value if convert is None else convert(value)
