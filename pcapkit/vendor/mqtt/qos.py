# -*- coding: utf-8 -*-
"""MQTT Quality of Service Levels
====================================

.. module:: pcapkit.vendor.mqtt.qos

This module contains the vendor crawler for **MQTT Quality of Service Levels**,
which is automatically generating :class:`pcapkit.const.mqtt.qos.QoS`.

The crawler reads :data:`DATA` rather than a URL: the levels are fixed by Table 3.2
of `MQTT Version 3.1.1`_, which section 4.3 of `MQTT Version 5.0`_ keeps, OASIS
standards that request no IANA registry for them. A value is the two-bit QoS of
a PUBLISH packet, a will or a subscription.

.. _MQTT Version 3.1.1: https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['QoS']

#: QoS levels of Table 3.2 of MQTT 3.1.1.
#:
#: Maps a level to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('At_most_once_delivery', 'at most once delivery [MQTT 3.1.1; MQTT 5.0]'),
    1: ('At_least_once_delivery', 'at least once delivery [MQTT 3.1.1; MQTT 5.0]'),
    2: ('Exactly_once_delivery', 'exactly once delivery [MQTT 3.1.1; MQTT 5.0]'),
}  # type: dict[int, tuple[str, str]]


class QoS(Vendor):
    """MQTT Quality of Service Levels [MQTT 3.1.1; MQTT 5.0]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 3'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.mqtt.qos.DATA`).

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
            Enumeration fields and missing fields, the latter resolving level 3,
            which must not be used.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: reserved, must not be used [MQTT 3.1.1; MQTT 5.0]',
            "return cls._unregistered_member(value, 'Reserved')",
        ]
        return enum, miss


if __name__ == '__main__':
    QoS()
