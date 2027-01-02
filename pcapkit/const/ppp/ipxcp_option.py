# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""PPP (IPXCP) Configuration Options
=======================================

.. module:: pcapkit.const.ppp.ipxcp_option

This module contains the constant enumeration for **PPP (IPXCP) Configuration Options**,
which is automatically generated from :class:`pcapkit.vendor.ppp.ipxcp_option.IPXCPOption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['IPXCPOption']


class IPXCPOption(EnumRegistry, IntEnum):
    """[IPXCPOption] PPP (IPXCP) Configuration Options"""

    #: Vendor-Specific [:rfc:`2153#section-2.1`]
    Vendor_Specific = 0

    #: IPX-Network-Number [:rfc:`1552`]
    IPX_Network_Number = 1

    #: IPX-Node-Number [:rfc:`1552`]
    IPX_Node_Number = 2

    #: IPX-Compression-Protocol [:rfc:`1552`]
    IPX_Compression_Protocol = 3

    #: IPX-Routing-Protocol [:rfc:`1552`]
    IPX_Routing_Protocol = 4

    #: IPX-Router-Name [:rfc:`1552`]
    IPX_Router_Name = 5

    #: IPX-Configuration-Complete [:rfc:`1552`]
    IPX_Configuration_Complete = 6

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
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> IPXCPOption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
