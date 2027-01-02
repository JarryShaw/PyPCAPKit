# -*- coding: utf-8 -*-
"""MQTT Subscribe Return Codes
=================================

.. module:: pcapkit.vendor.mqtt.subscribe_return_code

This module contains the vendor crawler for **MQTT Subscribe Return Codes**,
which is automatically generating :class:`pcapkit.const.mqtt.subscribe_return_code.SubscribeReturnCode`.

The crawler reads :data:`DATA` rather than a URL: the codes are fixed by section
3.9.3 of `MQTT Version 3.1.1`_, an OASIS standard that requests no IANA registry
for them. A value is an octet of an MQTT 3.1.1 SUBACK packet's payload; MQTT 5.0
replaces it with a reason code.

.. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['SubscribeReturnCode']

#: Return codes of section 3.9.3 of MQTT 3.1.1.
#:
#: Maps a code to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0x00: ('Success_Maximum_QoS_0', 'success, maximum QoS 0 [MQTT 3.1.1]'),
    0x01: ('Success_Maximum_QoS_1', 'success, maximum QoS 1 [MQTT 3.1.1]'),
    0x02: ('Success_Maximum_QoS_2', 'success, maximum QoS 2 [MQTT 3.1.1]'),
    0x80: ('Failure', 'failure [MQTT 3.1.1]'),
}  # type: dict[int, tuple[str, str]]


class SubscribeReturnCode(Vendor):
    """MQTT Subscribe Return Codes [MQTT 3.1.1]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x00 <= value <= 0xFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.mqtt.subscribe_return_code.DATA`).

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
            Enumeration fields and missing fields, the latter resolving the
            other codes, which are reserved.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, f'0x{code:02X}')
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = 0x{code:02X}')
        miss = [
            '#: reserved [MQTT 3.1.1]',
            "return cls._unregistered_member(value, 'Reserved')",
        ]
        return enum, miss


if __name__ == '__main__':
    SubscribeReturnCode()
