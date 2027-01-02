# -*- coding: utf-8 -*-
"""CARD Option Types
=======================

.. module:: pcapkit.vendor.icmp.card_option_type

This module contains the vendor crawler for **CARD Option Types**,
which is automatically generating :class:`pcapkit.const.icmp.card_option_type.CARDOptionType`.

The registry is the rows of :rfc:`4065` in two of IANA's, scraped from
:attr:`CARDOptionType.LINK` and :data:`ND_LINK`: the Mobile IP extensions of ICMP
Router Discovery messages, which section 3 takes the IPv4 option types from, and the
IPv6 Neighbor Discovery options, which section 4 takes the IPv6 ones from. A value
both list, as 138 and 139 are, is taken from the first. A value is the first octet of
an option of a CARD message (:rfc:`4066#section-5.1.2`).

A value without such a row raises :exc:`ValueError` rather than read as
``Unassigned``: the other rows give it to another extension or option, or leave it
unassigned in one registry alone. An IPv6 CARD Reply carries SEND's RSA Signature
option, ND option 12 (:class:`~pcapkit.const.icmpv6.nd_option.NDOption`), where IPv4
has the MN-AR signature option (:rfc:`4066#section-6.3`, which :rfc:`4065#section-3`
cites as 6.4).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import csv
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['CARDOptionType']

#: Link to IANA's IPv6 Neighbor Discovery Option Formats registry, whose rows of
#: :rfc:`4065` are the IPv6 CARD option types (section 4).
ND_LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-5.csv'


class CARDOptionType(Vendor):
    """CARD Option Types [:rfc:`4066`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/mobileip-numbers/mobileip-numbers-3.csv'

    def request(self, text: Optional[str] = None) -> list[str]:
        """Fetch CSV file, keeping the rows of :rfc:`4065`.

        Args:
            text: Context from :attr:`~CARDOptionType.LINK` or :data:`ND_LINK`.

        Returns:
            Its header, then each row whose reference is :rfc:`4065`.

        """
        data = super().request(text)
        return data[:1] + [row for row in data[1:] if '[RFC 4065]' in next(csv.reader([row]))[2]]

    def _request(self) -> list[str]:
        """Fetch both registries, :attr:`~CARDOptionType.LINK` then :data:`ND_LINK`.

        Returns:
            What :meth:`request` keeps of the first, then the rows it keeps of the
            second for values the first lacks.

        """
        data = super()._request()
        self.LINK = ND_LINK
        try:
            more = super()._request()
        finally:
            del self.LINK
        codes = {next(csv.reader([row]))[0] for row in data[1:]}
        return data + [row for row in more[1:] if next(csv.reader([row]))[0] not in codes]


if __name__ == '__main__':
    CARDOptionType()
