# -*- coding: utf-8 -*-
"""PPP OSINLCP Configuration Option Types
============================================

.. module:: pcapkit.vendor.ppp.osinlcp_option

This module contains the vendor crawler for **PPP OSINLCP Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.osinlcp_option.OSINLCPOption`.

A value is the Type of a Configuration Option of the OSI Network Layer Control
Protocol (:rfc:`1377#section-3`). The crawlers of ATCP, BCP, BVCP, IPXCP,
NBFCP, SDCP and TNCP inherit this one: where a registry lists no unassigned range,
:meth:`OSINLCPOption.process` resolves every value it does not list as
Unassigned, and where it lists no type 0, :meth:`OSINLCPOption.request` adds
the Vendor-Specific option :rfc:`2153#section-2.1` gives every control protocol.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import csv
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['OSINLCPOption']


class OSINLCPOption(Vendor):
    """PPP OSINLCP Configuration Option Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-14.csv'

    def request(self, text: Optional[str] = None) -> list[str]:
        """Fetch CSV file.

        Args:
            text: Context from :attr:`~pcapkit.vendor.default.Vendor.LINK`.

        Returns:
            CSV data, with a first row naming type 0 the Vendor-Specific
            option (:rfc:`2153#section-2.1`) where the registry lists no type
            0 (:issue:`3760`).

        """
        data = super().request(text)
        if data and all(row[:1] != ['0'] for row in csv.reader(data[1:])):
            data.insert(1, '0,Vendor-Specific,"[RFC2153, Section 2.1]"')
        return data

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving every
            value the registry does not list as ``Unassigned`` where it lists no
            unassigned range.

        """
        enum, miss = super().process(data)
        if not miss:
            miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    OSINLCPOption()
