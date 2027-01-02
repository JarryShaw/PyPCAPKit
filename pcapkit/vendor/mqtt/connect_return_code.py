# -*- coding: utf-8 -*-
"""MQTT Connect Return Codes
===============================

.. module:: pcapkit.vendor.mqtt.connect_return_code

This module contains the vendor crawler for **MQTT Connect Return Codes**,
which is automatically generating :class:`pcapkit.const.mqtt.connect_return_code.ConnectReturnCode`.

The crawler reads :data:`DATA` rather than a URL: the codes are fixed by Table 3.1
of `MQTT Version 3.1.1`_, an OASIS standard that requests no IANA registry for
them. A value is the second octet of an MQTT 3.1.1 CONNACK packet's variable
header; MQTT 5.0 replaces it with a reason code.

.. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ConnectReturnCode']

#: Connect Return codes of Table 3.1 of MQTT 3.1.1.
#:
#: Maps a code to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('Connection_Accepted', 'connection accepted [MQTT 3.1.1]'),
    1: ('Unacceptable_Protocol_Version', 'connection refused, unacceptable protocol version [MQTT 3.1.1]'),
    2: ('Identifier_Rejected', 'connection refused, identifier rejected [MQTT 3.1.1]'),
    3: ('Server_Unavailable', 'connection refused, server unavailable [MQTT 3.1.1]'),
    4: ('Bad_User_Name_or_Password', 'connection refused, bad user name or password [MQTT 3.1.1]'),
    5: ('Not_Authorized', 'connection refused, not authorized [MQTT 3.1.1]'),
}  # type: dict[int, tuple[str, str]]


class ConnectReturnCode(Vendor):
    """MQTT Connect Return Codes [MQTT 3.1.1]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.mqtt.connect_return_code.DATA`).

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
            Enumeration fields and missing fields, the latter resolving codes 6
            to 255, reserved for future use.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: reserved for future use [MQTT 3.1.1]',
            "return cls._unregistered_member(value, 'Reserved')",
        ]
        return enum, miss


if __name__ == '__main__':
    ConnectReturnCode()
