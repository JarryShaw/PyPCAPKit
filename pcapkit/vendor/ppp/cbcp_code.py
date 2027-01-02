# -*- coding: utf-8 -*-
"""PPP CBCP Codes
====================

.. module:: pcapkit.vendor.ppp.cbcp_code

This module contains the vendor crawler for **PPP CBCP Codes**,
which is automatically generating :class:`pcapkit.const.ppp.cbcp_code.CBCPCode`.

The crawler reads :data:`DATA` rather than a URL, as IANA keeps no registry of
these values. A value is the Code field of a Callback Control Protocol packet,
as Microsoft's Open Specification [MS-CBCP] defines it (section 2.2.4). Code 0
is not the Vendor Specific packet of :rfc:`2153#section-1.1`, as CBCP has no
vendor-extensible fields ([MS-CBCP] section 1.8).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['CBCPCode']

#: Codes of [MS-CBCP] section 2.2.4.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('Callback_Request', 'Callback Request [MS-CBCP section 2.2.4.1]'),
    2: ('Callback_Response', 'Callback Response [MS-CBCP section 2.2.4.2]'),
    3: ('Callback_Acknowledgment', 'Callback Acknowledgment [MS-CBCP section 2.2.4.3]'),
}  # type: dict[int, tuple[str, str]]


class CBCPCode(Vendor):
    """PPP CBCP Codes [MS-CBCP]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ppp.cbcp_code.DATA`).

        """
        return DATA

    def count(self, data: dict[int, tuple[str, str]]) -> Counter[str]:  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for name, _ in data.values())

    def process(self, data: dict[int, tuple[str, str]]) -> tuple[list[str], list[str]]:  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields, the latter resolving every
            value [MS-CBCP] assigns none.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: Unassigned [MS-CBCP section 2.2.4]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    CBCPCode()
