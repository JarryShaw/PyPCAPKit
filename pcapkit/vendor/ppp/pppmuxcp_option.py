# -*- coding: utf-8 -*-
"""PPP PPPMuxCP Configuration Option Types
=============================================

.. module:: pcapkit.vendor.ppp.pppmuxcp_option

This module contains the vendor crawler for **PPP PPPMuxCP Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.pppmuxcp_option.PPPMuxCPOption`.

The crawler reads :data:`DATA` rather than a URL, as IANA keeps no registry of
these values. A value is the Type of a Configuration Option of the PPP
Multiplexing Network Control Protocol (:rfc:`3153#section-2`), or type 0, the
Vendor-Specific option :rfc:`2153#section-2.1` gives every control protocol.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['PPPMuxCPOption']

#: Configuration Option Types of :rfc:`3153#section-2`, and the Vendor-Specific
#: option of :rfc:`2153#section-2.1`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('Vendor_Specific', 'Vendor-Specific [:rfc:`2153#section-2.1`]'),
    1: ('Default_PID', 'Default PID [:rfc:`3153#section-2`]'),
}  # type: dict[int, tuple[str, str]]


class PPPMuxCPOption(Vendor):
    """PPP PPPMuxCP Configuration Option Types [:rfc:`3153`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ppp.pppmuxcp_option.DATA`).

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
            value :rfc:`3153` assigns none.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: Unassigned [:rfc:`3153`]',
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    PPPMuxCPOption()
