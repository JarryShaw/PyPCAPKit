# -*- coding: utf-8 -*-
"""DHCPv6 Failover Server State
==================================

.. module:: pcapkit.vendor.dhcpv6.server_state

This module contains the vendor crawler for **DHCPv6 Failover Server State**,
which is automatically generating :class:`pcapkit.const.dhcpv6.server_state.ServerState`.

The crawler reads :data:`DATA` rather than a URL: the values are fixed by
:rfc:`8156#section-5.5.16`, and IANA publishes no registry for them.

"""

import collections
import sys
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ServerState']

#: Server state values of :rfc:`8156#section-5.5.16`.
#:
#: Maps a value to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('Reserved', 'reserved [:rfc:`8156`]'),
    1: ('STARTUP', 'startup state [:rfc:`8156`]'),
    2: ('NORMAL', 'normal state [:rfc:`8156`]'),
    3: ('COMMUNICATIONS_INTERRUPTED', 'communications interrupted [:rfc:`8156`]'),
    4: ('PARTNER_DOWN', 'partner down [:rfc:`8156`]'),
    5: ('POTENTIAL_CONFLICT', 'synchronizing [:rfc:`8156`]'),
    6: ('RECOVER', 'recovering bindings from partner [:rfc:`8156`]'),
    7: ('RECOVER_WAIT', 'waiting out MCLT after RECOVER [:rfc:`8156`]'),
    8: ('RECOVER_DONE', 'interlock state prior to NORMAL [:rfc:`8156`]'),
    9: ('RESOLUTION_INTERRUPTED', 'communications failed during resolution [:rfc:`8156`]'),
    10: ('CONFLICT_DONE', 'primary resolved its conflicts [:rfc:`8156`]'),
}  # type: dict[int, tuple[str, str]]


class ServerState(Vendor):
    """DHCPv6 Failover Server State [:rfc:`8156`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> 'dict[int, tuple[str, str]]':  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.dhcpv6.server_state.DATA`).

        """
        return DATA

    def count(self, data: 'dict[int, tuple[str, str]]') -> 'Counter[str]':  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for name, _ in data.values())

    def process(self, data: 'dict[int, tuple[str, str]]') -> 'tuple[list[str], list[str]]':  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields, the latter resolving every
            value the RFC lists none for as unassigned.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')

        miss = [
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        return enum, miss


if __name__ == '__main__':
    sys.exit(ServerState())  # type: ignore[arg-type]
