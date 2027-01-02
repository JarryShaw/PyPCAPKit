# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Base Special-Purpose MPLS Label Values
============================================

.. module:: pcapkit.const.mpls.label

This module contains the constant enumeration for **Base Special-Purpose MPLS Label Values**,
which is automatically generated from :class:`pcapkit.vendor.mpls.label.Label`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Label']


class Label(EnumRegistry, IntEnum):
    """[Label] Base Special-Purpose MPLS Label Values"""

    #: Protocol class(es) owning the ``__proto__`` dispatch registry keyed by
    #: this enumeration, read by
    #: :func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code`
    #: to resolve a bare member of it into its destination(s). The classes are
    #: named as lazy :class:`~pcapkit.corekit.module.ModuleDescriptor`
    #: references rather than imported, because :mod:`pcapkit.const` sits below
    #: :mod:`pcapkit.protocols` and importing one from here would be circular.
    __proto_dest__ = (
        ModuleDescriptor('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
    )

    #: IPv4 Explicit NULL Label [:rfc:`3032`]
    IPv4_Explicit_NULL_Label = 0

    #: Router Alert Label [:rfc:`3032`]
    Router_Alert_Label = 1

    #: IPv6 Explicit NULL Label [:rfc:`3032`]
    IPv6_Explicit_NULL_Label = 2

    #: Implicit NULL Label [:rfc:`3032`]
    Implicit_NULL_Label = 3

    #: MPLS Network Actions [:rfc:`9994`]
    MPLS_Network_Actions = 4

    #: Entropy Label Indicator (ELI) [:rfc:`6790`]
    Entropy_Label_Indicator = 7

    #: Generic Associated Channel Label [:rfc:`5586`]
    Generic_Associated_Channel_Label = 13

    #: OAM Alert Label [:rfc:`3429`]
    OAM_Alert_Label = 14

    #: Extension Label (XL) [:rfc:`7274`][:rfc:`9017`]
    Extension_Label = 15

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). Where :meth:`_missing_` leaves an
        in-range value unresolved, ``register`` may still mint one ``get``
        cannot find.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 15):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> Label:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 15):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 5 <= value <= 6:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 8 <= value <= 12:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
