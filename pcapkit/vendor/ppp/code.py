# -*- coding: utf-8 -*-
"""PPP LCP and IPCP Codes
============================

.. module:: pcapkit.vendor.ppp.code

This module contains the vendor crawler for **PPP LCP and IPCP Codes**,
which is automatically generating :class:`pcapkit.const.ppp.code.Code`.

A value is the Code field of a control packet in LCP's packet format
(:rfc:`1661#section-5`), which CCP, ECP, BACP and MPLSCP reuse.

"""
from __future__ import annotations

import csv

from pcapkit.vendor.default import Vendor

__all__ = ['Code']


class Code(Vendor):
    """PPP LCP and IPCP Codes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-3.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving the
            Codes past the last the registry lists, which it leaves unassigned.

        """
        enum, miss = super().process(data)
        reader = csv.reader(data)
        next(reader)  # header
        last = max(int(item[0]) for item in reader if item[0].isdigit())
        miss.append(f'if {last + 1} <= value <= 255:')
        miss.append('    #: Unassigned')
        miss.append("    return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    Code()
