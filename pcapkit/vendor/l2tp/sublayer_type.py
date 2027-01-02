# -*- coding: utf-8 -*-
"""L2-Specific Sublayer Type
===============================

.. module:: pcapkit.vendor.l2tp.sublayer_type

This module contains the vendor crawler for **L2-Specific Sublayer Type**,
which is automatically generating
:class:`pcapkit.const.l2tp.sublayer_type.SublayerType`.

The type is the two-octet value of the L2-Specific Sublayer AVP
(:rfc:`3931#section-5.4.4`). The registry lists no unassigned range, so a value
it does not list resolves as ``Unassigned``.

"""
from __future__ import annotations

import csv
import io

from pcapkit.vendor.default import Vendor

__all__ = ['SublayerType']


class SublayerType(Vendor):
    """L2-Specific Sublayer Type"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/l2tp-parameters/l2tp-parameters-37.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, of the rows with each cell's
            runs of whitespace collapsed, as the DOCSIS references wrap over
            indented lines; a value the registry does not list resolves as
            ``Unassigned``.

        """
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator='\n')
        for item in csv.reader(data):
            writer.writerow([' '.join(cell.split()) for cell in item])

        enum, miss = super().process(buffer.getvalue().splitlines())
        if not miss:
            miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    SublayerType()
