# -*- coding: utf-8 -*-
"""ICMPv6 Router Renumbering Codes
=====================================

.. module:: pcapkit.vendor.icmpv6.router_renumbering_code

This module contains the vendor crawler for **ICMPv6 Router Renumbering
Codes**, which is automatically generating
:class:`pcapkit.const.icmpv6.router_renumbering_code.RouterRenumberingCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmpv6.type import Type

__all__ = ['RouterRenumberingCode']


class RouterRenumberingCode(Type):
    """ICMPv6 Router Renumbering Codes [:rfc:`2894`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-16.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        IANA exports this registry as ``Code,Name`` alone, so each row gains the
        empty ``Reference`` column :class:`~pcapkit.vendor.icmpv6.type.Type` reads.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields.

        """
        return super().process([f'{row},' for row in data])


if __name__ == '__main__':
    RouterRenumberingCode()
