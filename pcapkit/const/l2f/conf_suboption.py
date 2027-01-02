# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""L2F_CONF Sub-Options
==========================

.. module:: pcapkit.const.l2f.conf_suboption

This module contains the constant enumeration for **L2F_CONF Sub-Options**,
which is automatically generated from :class:`pcapkit.vendor.l2f.conf_suboption.ConfSuboption`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ConfSuboption']


class ConfSuboption(EnumRegistry, IntEnum):
    """[ConfSuboption] L2F_CONF Sub-Options [:rfc:`2341`]"""

    #: Name of peer sending L2F_CONF [:rfc:`2341`]
    L2F_CONF_NAME = 0x02

    #: Random number peer challenges with [:rfc:`2341`]
    L2F_CONF_CHAL = 0x03

    #: Assigned_CLID for peer to use [:rfc:`2341`]
    L2F_CONF_CLID = 0x04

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
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ConfSuboption:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return cls._unregistered_member(value, 'Unassigned')
