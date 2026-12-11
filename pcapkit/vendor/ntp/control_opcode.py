# -*- coding: utf-8 -*-
"""NTP Control Message Operation Codes
=========================================

.. module:: pcapkit.vendor.ntp.control_opcode

This module contains the vendor crawler for **NTP Control Message Operation Codes**,
which is automatically generating :class:`pcapkit.const.ntp.control_opcode.ControlOpcode`.

The crawler reads :data:`DATA` rather than a URL: the codes are fixed by Table 1
of :rfc:`9327#section-2`, which requests no IANA registry for them.

"""

import collections
import sys
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ControlOpcode']

#: Operation codes of Table 1 of :rfc:`9327#section-2`.
#:
#: Maps a code to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('Reserved', 'reserved [:rfc:`9327`]'),
    1: ('Read_Status', 'read status command/response [:rfc:`9327`]'),
    2: ('Read_Variables', 'read variables command/response [:rfc:`9327`]'),
    3: ('Write_Variables', 'write variables command/response [:rfc:`9327`]'),
    4: ('Read_Clock_Variables', 'read clock variables command/response [:rfc:`9327`]'),
    5: ('Write_Clock_Variables', 'write clock variables command/response [:rfc:`9327`]'),
    6: ('Set_Trap_Address_Port', 'set trap address/port command/response [:rfc:`9327`]'),
    7: ('Trap_Response', 'trap response [:rfc:`9327`]'),
    8: ('Runtime_Configuration', 'runtime configuration command/response [:rfc:`9327`]'),
    9: ('Export_Configuration_to_File', 'export configuration to file command/response [:rfc:`9327`]'),
    10: ('Retrieve_Remote_Address_Stats', 'retrieve remote address stats command/response [:rfc:`9327`]'),
    11: ('Retrieve_Ordered_List', 'retrieve ordered list command/response [:rfc:`9327`]'),
    12: ('Request_Client_Specific_Nonce', 'request client-specific nonce command/response [:rfc:`9327`]'),
    31: ('Unset_Trap_Address_Port', 'unset trap address/port command/response [:rfc:`9327`]'),
}  # type: dict[int, tuple[str, str]]

#: The range of Table 1 of :rfc:`9327#section-2` it reserves, as the first and the
#: last code.
RESERVED = (13, 30)


class ControlOpcode(Vendor):
    """NTP Control Message Operation Codes [:rfc:`9327`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 31'

    def request(self) -> 'dict[int, tuple[str, str]]':  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.ntp.control_opcode.DATA`).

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
            Enumeration fields and missing fields, the latter resolving the
            reserved range (:data:`~pcapkit.vendor.ntp.control_opcode.RESERVED`).

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')

        start, stop = RESERVED
        miss = [
            f'if {start} <= value <= {stop}:',
            '    #: reserved [:rfc:`9327`]',
            "    return cls._unregistered_member(value, 'Reserved')",
        ]
        return enum, miss


if __name__ == '__main__':
    sys.exit(ControlOpcode())  # type: ignore[arg-type]
