# -*- coding: utf-8 -*-
"""ICMPv6 Mobile Prefix Solicitation Codes
=============================================

.. module:: pcapkit.vendor.icmpv6.mobile_prefix_solicitation_code

This module contains the vendor crawler for **ICMPv6 Mobile Prefix Solicitation
Codes**, which is automatically generating
:class:`pcapkit.const.icmpv6.mobile_prefix_solicitation_code.MobilePrefixSolicitationCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import csv
from typing import TYPE_CHECKING

from pcapkit.vendor.icmpv6.type import Type

__all__ = ['MobilePrefixSolicitationCode']

if TYPE_CHECKING:
    from typing import Optional


class MobilePrefixSolicitationCode(Type):
    """ICMPv6 Mobile Prefix Solicitation Codes [:rfc:`6275`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-23.csv'

    def request(self, text: Optional[str] = None) -> list[str]:
        """Fetch CSV file.

        IANA lists this registry's code 0 without a name, so a row whose name is
        missing or blank is dropped, and its code resolves as unassigned through
        ``_missing_``.

        Args:
            text: Context from :attr:`~MobilePrefixSolicitationCode.LINK`.

        Returns:
            CSV data.

        """
        data = super().request(text)
        named = (line for line in data[1:] if ''.join(next(csv.reader([line]))[1:2]).strip())
        return [*data[:1], *named]


if __name__ == '__main__':
    MobilePrefixSolicitationCode()
