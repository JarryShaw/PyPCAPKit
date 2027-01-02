# -*- coding: utf-8 -*-
"""Registry Helpers
======================

.. module:: pcapkit.corekit.registry

:mod:`pcapkit.corekit.registry` contains the helpers the
registrars use to compare registry entries and to put back
the entry a registry shipped with, so that an override of a
built-in can be undone (:issue:`1363`, :issue:`1364`).

.. versionadded:: 1.7.0

   Moved here from ``pcapkit.interface.registry``, with no re-export
   (:issue:`2838`).

"""
import sys
from typing import TYPE_CHECKING

import aenum

from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.utilities.compat import StrEnum
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Self

__all__ = ['same_entry', 'restore_shipped', 'restore_shipped_dumper', 'RegistryName']


class RegistryName(StrEnum):
    """Base of the enumerations naming the keys of an open registry (:issue:`4456`).

    A member is the :class:`str` its registry is keyed by, so it equals and hashes as
    that string, and the registry is keyed by members. Registering under a new name
    adds a member for it, through :meth:`extend`. A :class:`str` given where a member
    is taken is read as the member it names, through :meth:`lookup`; one no member
    names stays a :class:`str`, as a name no one registered.

    A subclass whose registry ignores case says how it folds a name in
    :meth:`_fold`, and a name is then read in any case. The base folds nothing.
    A subclass that takes only some names says which in :meth:`_holds`.

    A member shows as the :class:`str` it equals, under :func:`repr` as under
    :class:`str`, so that a message or a :func:`repr` naming the key reads as the
    plain key would. A member pickles as the key it equals, and one added
    where it was registered is added again where it is loaded.

    .. versionadded:: 1.13.0

    """

    def __repr__(self) -> 'str':
        return repr(self._value_)

    def __reduce_ex__(self, protocol: 'Any') -> 'tuple[Any, tuple[str]]':
        # NOTE: through ``extend`` rather than the class's own lookup, which a process
        # that never registered the key cannot answer.
        return type(self).extend, (self._value_,)

    @classmethod
    def _fold(cls, name: 'str') -> 'str':
        """``name`` as the registry compares it: as given, unless a subclass folds case."""
        return name

    @classmethod
    def _holds(cls, name: 'str') -> 'bool':
        """Tell whether a member may hold ``name``: any name, unless a subclass says."""
        return True

    @classmethod
    def _missing_(cls, value: 'object') -> 'Self | None':
        """The member ``value`` names, as the registry compares names."""
        if not isinstance(value, str):
            return None
        folded = cls._fold(value)
        member = cls._value2member_map_.get(folded)
        if member is not None:
            return member  # type: ignore[return-value]
        return next((member for member in cls if cls._fold(member.value) == folded), None)

    @classmethod
    def lookup(cls, name: 'Any') -> 'Self | Any':
        """The member ``name`` names, or ``name`` as given where none does.

        Args:
            name: The registry key.

        Returns:
            The member, or ``name`` itself, a name no one registered.

        """
        # NOTE: not ``cls(name)``, which builds a new enumeration while ``cls`` has no member.
        member = cls._missing_(name)
        return name if member is None else member

    @classmethod
    def extend(cls, name: 'Any') -> 'Self | Any':
        """The member ``name`` names, added where it is new, as a key registered under it.

        The member added is named ``name`` upper-cased, with a ``_2``, ``_3`` and on
        suffix where a member of another value has that name already, as when a
        name differs from another only in case.

        Args:
            name: The registry key.

        Returns:
            The member; ``name`` itself where no member can hold it, as a key that is
            no :class:`str`, or a name :meth:`_holds` refuses.

        """
        member = cls.lookup(name)
        if isinstance(member, cls) or not isinstance(name, str) or not cls._holds(name):
            return member
        stem = name.upper()
        for index in range(1, len(cls._member_map_) + 3):
            try:
                aenum.extend_enum(cls, stem if index == 1 else f'{stem}_{index}', name)
            except (TypeError, ValueError):
                continue
            return cls.lookup(name)
        return name

def same_entry(entry: 'Any', other: 'Any') -> 'bool':
    """Tell whether two registry entries name the same class.

    An entry is a class or a :class:`~pcapkit.corekit.module.ModuleDescriptor`.
    Two descriptors are the same entry when they are equal, and a descriptor
    and a class are when the descriptor names that class. The class is looked
    up in :data:`sys.modules` rather than imported: a class someone holds has
    its module loaded already, so a descriptor whose module is not loaded
    cannot name it, and an optional engine that is not installed is never
    imported to answer the question.

    The comparison is symmetric, and two classes are the same entry only when
    they are the same object.

    Arguments:
        entry: registry entry
        other: registry entry to compare against

    Returns:
        :data:`True` if both name the same class.

    """
    if entry is other:
        return True
    if isinstance(entry, ModuleDescriptor) and isinstance(other, ModuleDescriptor):
        return entry == other
    if isinstance(other, ModuleDescriptor):
        entry, other = other, entry
    if not isinstance(entry, ModuleDescriptor) or not isinstance(entry.name, str):
        return False
    module = sys.modules.get(entry.module)
    return module is not None and getattr(module, entry.name, None) is other


def restore_shipped(registry: 'dict[str, Any]', key: 'str', shipped: 'Any', kind: 'str') -> 'None':
    """Put the entry ``registry`` shipped with back under ``key``.

    The public registrars call this when handed the built-in that shipped under
    ``key``, so an override can be undone (:issue:`1363`). It stores the shipped
    object itself, a descriptor if a descriptor shipped, and it is a silent
    no-op when the incumbent already names the shipped class, as decided by
    :func:`same_entry`.

    Arguments:
        registry: registry to restore
        key: registry key
        shipped: entry the registry shipped with under ``key``
        kind: entry kind, for the warning message

    Warns:
        RegistryWarning: If a different class is registered under ``key``; it
            is overwritten.

    """
    incumbent = registry.get(key)
    if incumbent is not None and same_entry(shipped, incumbent):
        return
    if incumbent is not None:
        warn(f'{kind} {key} already registered, overwriting', RegistryWarning)
    registry[key] = shipped


def restore_shipped_dumper(registry: 'dict[str, Any]', format: 'str',  # pylint: disable=redefined-builtin
                           shipped: 'tuple[Any, str | None]', ext: 'str') -> 'None':
    """Put the dumper ``registry`` shipped with back under ``format``.

    The ``__output__`` counterpart of :func:`restore_shipped`: an entry is a
    ``(dumper, ext)`` pair, so the shipped pair itself is stored when ``ext``
    matches it, and the shipped dumper with the new ``ext`` otherwise. A
    re-registration that only changes ``ext`` stays silent, as the dumper
    registrars document.

    The incumbent is read with :meth:`dict.get`, so an ``__output__`` that is a
    :class:`collections.defaultdict` gains no entry from the lookup.

    Arguments:
        registry: ``__output__`` registry to restore
        format: format name
        shipped: ``(dumper, ext)`` pair the registry shipped with under ``format``
        ext: file extension

    Warns:
        RegistryWarning: If a different dumper is registered for ``format``;
            it is overwritten.

    """
    incumbent = registry.get(format)
    if incumbent is not None and not same_entry(shipped[0], incumbent[0]):
        warn(f'dumper {format} already registered, overwriting', RegistryWarning)
    elif incumbent is not None and incumbent[1] == ext:
        return
    registry[format] = shipped if ext == shipped[1] else (shipped[0], ext)
