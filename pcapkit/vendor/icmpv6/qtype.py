# -*- coding: utf-8 -*-
"""ICMPv6 Node Information Qtypes
====================================

.. module:: pcapkit.vendor.icmpv6.qtype

This module contains the vendor crawler for **ICMPv6 Node Information Qtypes**,
which is automatically generating :class:`pcapkit.const.icmpv6.qtype.Qtype`.

The registry lists values up to 255 only, but a Qtype is two octets: a value
past its listing resolves as ``Unassigned`` too.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['Qtype']


class Qtype(Vendor):
    """ICMPv6 Node Information Qtypes [:rfc:`4620`]"""

    #: Value limit checker. Qtype is a 16-bit field (:rfc:`4620#section-4`),
    #: though IANA lists values up to 255 only.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-10.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        IANA lists Qtypes up to 255 only, but the field is 16 bits
        (:rfc:`4620#section-4`), and :rfc:`4620#section-7` leaves each value it
        does not define to IETF Consensus. So after the registry's own ranges,
        every other value the field holds resolves as ``Unassigned``.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields.

        """
        enum, miss = super().process(data)
        miss.append("#: Unassigned, past IANA's listing [:rfc:`4620#section-4`]")
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    Qtype()
