# -*- coding: utf-8 -*-
"""PPP CBCP Callback Configuration Option Types
==================================================

.. module:: pcapkit.vendor.ppp.cbcp_option

This module contains the vendor crawler for **PPP CBCP Callback Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.cbcp_option.CBCPOption`.

The crawler reads :data:`DATA` rather than a URL, as IANA keeps no registry of
these values. A value is the Callback Type of a Callback Configuration Option of
the Callback Control Protocol, as [MS-CBCP] defines it (section 2.2.3), or type 4,
which Microsoft's Internet-Draft of the protocol has too
(draft-gidwani-ppp-callback-cp-00 section 3.2). Type 0 is not the Vendor-Specific
option of :rfc:`2153#section-2.1`, as CBCP has no vendor-extensible fields
([MS-CBCP] section 1.8).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['CBCPOption']

#: Callback Types of [MS-CBCP] section 2.2.3 and
#: draft-gidwani-ppp-callback-cp-00 section 3.2.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    1: ('No_Callback', 'No callback [MS-CBCP section 2.2.3]'),
    2: ('User_Specified_Number', 'Callback to a user-specified number [MS-CBCP section 2.2.3]'),
    3: ('Pre_Specified_Number', 'Callback to a pre-specified number [MS-CBCP section 2.2.3]'),
    4: ('List_of_Numbers', 'Callback to any of a list of numbers [draft-gidwani-ppp-callback-cp-00 section 3.2]'),
}  # type: dict[int, tuple[str, str]]


class CBCPOption(Vendor):
    """PPP CBCP Callback Configuration Option Types [MS-CBCP]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ppp.cbcp_option.DATA`).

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
            '#: Unassigned [MS-CBCP section 2.2.3]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    CBCPOption()
