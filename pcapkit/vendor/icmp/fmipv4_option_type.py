# -*- coding: utf-8 -*-
"""FMIPv4 Option Types
=========================

.. module:: pcapkit.vendor.icmp.fmipv4_option_type

This module contains the vendor crawler for **FMIPv4 Option Types**,
which is automatically generating :class:`pcapkit.const.icmp.fmipv4_option_type.FMIPv4OptionType`.

The registry is the rows of :rfc:`4988` in IANA's Mobile IP extensions of ICMP Router
Discovery messages, scraped from :attr:`FMIPv4OptionType.LINK`, which section 8 takes
the option types from. A value is the first octet of an option of an FMIPv4 message
(:rfc:`4988#section-6`).

A value without such a row raises :exc:`ValueError` rather than read as
``Unassigned``: the other rows give it to another extension, or leave it unassigned.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import csv
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['FMIPv4OptionType']


class FMIPv4OptionType(Vendor):
    """FMIPv4 Option Types [:rfc:`4988`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/mobileip-numbers/mobileip-numbers-3.csv'

    def request(self, text: Optional[str] = None) -> list[str]:
        """Fetch CSV file, keeping the rows of :rfc:`4988`.

        Args:
            text: Context from :attr:`~FMIPv4OptionType.LINK`.

        Returns:
            Its header, then each row whose reference is :rfc:`4988`.

        """
        data = super().request(text)
        return data[:1] + [row for row in data[1:] if '[RFC 4988]' in next(csv.reader([row]))[2]]


if __name__ == '__main__':
    FMIPv4OptionType()
