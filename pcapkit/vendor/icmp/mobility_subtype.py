# -*- coding: utf-8 -*-
"""Experimental Mobility Protocol Subtypes
=============================================

.. module:: pcapkit.vendor.icmp.mobility_subtype

This module contains the vendor crawler for **Experimental Mobility Protocol Subtypes**,
which is automatically generating :class:`pcapkit.const.icmp.mobility_subtype.MobilitySubtype`.

The registry is IANA's Experimental Mobility Protocol Subtype Registry, which
:rfc:`4065#section-8` sets up for the one-octet subtype of an ICMP type 41 or ICMPv6
type 150 message. Its Fast Handovers messages are ICMPv6 ones at 2 to 5
(:rfc:`4068#section-9`) and ICMP ones at 6 to 9 (:rfc:`4988#section-8`). The registry
lists no range, so a value it does not list resolves as ``Unassigned``.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['MobilitySubtype']


class MobilitySubtype(Vendor):
    """Experimental Mobility Protocol Subtypes [:rfc:`4065`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ex-mobility-subtypes/ex-mobility-subtypes-1.csv'

    def request(self, text: Optional[str] = None) -> list[str]:
        """Fetch CSV file, its value column first.

        IANA's export puts a subtype's protocol or message before its value, the
        reverse of the ``Value,Description,Reference`` columns
        :meth:`~pcapkit.vendor.default.Vendor.count` and
        :meth:`~pcapkit.vendor.default.Vendor.process` read.

        Args:
            text: Context from :attr:`~MobilitySubtype.LINK`.

        Returns:
            CSV data, the first two cells of each row swapped.

        """
        file = io.StringIO()
        csv.writer(file, lineterminator='\r\n').writerows(
            [code, name, *rest] for name, code, *rest in csv.reader(super().request(text)))
        return super().request(file.getvalue())

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving a value the
            registry does not list as ``Unassigned``.

        """
        enum, miss = super().process(data)
        miss.append('#: Unassigned [:rfc:`4065#section-8`]')
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    MobilitySubtype()
