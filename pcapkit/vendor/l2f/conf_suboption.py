# -*- coding: utf-8 -*-
"""L2F_CONF Sub-Options
==========================

.. module:: pcapkit.vendor.l2f.conf_suboption

This module contains the vendor crawler for **L2F_CONF Sub-Options**,
which is automatically generating :class:`pcapkit.const.l2f.conf_suboption.ConfSuboption`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`2341` fixes the values and
requests no IANA registry for them. A value is the octet opening a sub-option of an
``L2F_CONF`` message (:rfc:`2341#section-4.4.2`).

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ConfSuboption']

#: Sub-options of ``L2F_CONF`` in :rfc:`2341#section-4.4`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0x02: ('L2F_CONF_NAME', 'Name of peer sending L2F_CONF [:rfc:`2341`]'),
    0x03: ('L2F_CONF_CHAL', 'Random number peer challenges with [:rfc:`2341`]'),
    0x04: ('L2F_CONF_CLID', 'Assigned_CLID for peer to use [:rfc:`2341`]'),
}  # type: dict[int, tuple[str, str]]


class ConfSuboption(Vendor):
    """L2F_CONF Sub-Options [:rfc:`2341`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.l2f.conf_suboption.DATA`).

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
            Enumeration fields and missing fields, the latter resolving the values
            :rfc:`2341#section-4.4` defines for none, which :rfc:`2341#section-4.4.1`
            makes invalid.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = 0x{code:02X}')
        miss = [
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    ConfSuboption()
