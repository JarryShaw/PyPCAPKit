# -*- coding: utf-8 -*-
"""ICMPv6 Time Exceeded Codes
================================

.. module:: pcapkit.vendor.icmpv6.time_exceeded_code

This module contains the vendor crawler for **ICMPv6 Time Exceeded
Codes**, which is automatically generating
:class:`pcapkit.const.icmpv6.time_exceeded_code.TimeExceededCode`.

.. versionchanged:: 1.13.0

   Subclasses :class:`~pcapkit.vendor.icmpv6.type.Type`, so the Unassigned fill
   is generated after IANA's ranges rather than ahead of them (:issue:`3778`).

"""
from __future__ import annotations

from pcapkit.vendor.icmpv6.type import Type

__all__ = ['TimeExceededCode']


class TimeExceededCode(Type):
    """ICMPv6 Time Exceeded Codes [:rfc:`4443`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-4.csv'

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
    TimeExceededCode()
