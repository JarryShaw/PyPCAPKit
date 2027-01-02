# -*- coding: utf-8 -*-
"""MQTT Control Packet Types
===============================

.. module:: pcapkit.vendor.mqtt.packet_type

This module contains the vendor crawler for **MQTT Control Packet Types**,
which is automatically generating :class:`pcapkit.const.mqtt.packet_type.PacketType`.

The crawler reads :data:`DATA` rather than a URL: the types are fixed by Table 2.1
of `MQTT Version 3.1.1`_ and Table 2-1 of `MQTT Version 5.0`_, OASIS standards
that request no IANA registry for them. A value is the high four bits of a
packet's first octet. Type 15 is reserved in MQTT 3.1.1.

.. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['PacketType']

#: Control Packet types of Table 2.1 of MQTT 3.1.1 and Table 2-1 of MQTT 5.0.
#:
#: Maps a type to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('Reserved', 'forbidden [MQTT 3.1.1; MQTT 5.0]'),
    1: ('CONNECT', 'client request to connect to server [MQTT 3.1.1; MQTT 5.0]'),
    2: ('CONNACK', 'connect acknowledgment [MQTT 3.1.1; MQTT 5.0]'),
    3: ('PUBLISH', 'publish message [MQTT 3.1.1; MQTT 5.0]'),
    4: ('PUBACK', 'publish acknowledgment [MQTT 3.1.1; MQTT 5.0]'),
    5: ('PUBREC', 'publish received, assured delivery part 1 [MQTT 3.1.1; MQTT 5.0]'),
    6: ('PUBREL', 'publish release, assured delivery part 2 [MQTT 3.1.1; MQTT 5.0]'),
    7: ('PUBCOMP', 'publish complete, assured delivery part 3 [MQTT 3.1.1; MQTT 5.0]'),
    8: ('SUBSCRIBE', 'client subscribe request [MQTT 3.1.1; MQTT 5.0]'),
    9: ('SUBACK', 'subscribe acknowledgment [MQTT 3.1.1; MQTT 5.0]'),
    10: ('UNSUBSCRIBE', 'unsubscribe request [MQTT 3.1.1; MQTT 5.0]'),
    11: ('UNSUBACK', 'unsubscribe acknowledgment [MQTT 3.1.1; MQTT 5.0]'),
    12: ('PINGREQ', 'PING request [MQTT 3.1.1; MQTT 5.0]'),
    13: ('PINGRESP', 'PING response [MQTT 3.1.1; MQTT 5.0]'),
    14: ('DISCONNECT', 'disconnect notification [MQTT 3.1.1; MQTT 5.0]'),
    15: ('AUTH', 'authentication exchange [MQTT 5.0]; reserved [MQTT 3.1.1]'),
}  # type: dict[int, tuple[str, str]]


class PacketType(Vendor):
    """MQTT Control Packet Types [MQTT 3.1.1; MQTT 5.0]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 15'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.mqtt.packet_type.DATA`).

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
            Enumeration fields and missing fields, the latter empty: every type
            the four-bit field carries is defined.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        return enum, []


if __name__ == '__main__':
    PacketType()
