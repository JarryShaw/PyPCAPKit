# -*- coding: utf-8 -*-
"""MQTT Retain Handling Options
==================================

.. module:: pcapkit.vendor.mqtt.retain_handling

This module contains the vendor crawler for **MQTT Retain Handling Options**,
which is automatically generating :class:`pcapkit.const.mqtt.retain_handling.RetainHandling`.

The crawler reads :data:`DATA` rather than a URL: the options are fixed by section
3.8.3.1 of `MQTT Version 5.0`_, an OASIS standard that requests no IANA registry
for them. A value is bits 4 and 5 of a subscription's Subscription Options.

.. _MQTT Version 5.0: https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['RetainHandling']

#: Retain Handling options of section 3.8.3.1 of MQTT 5.0.
#:
#: Maps an option to the enumeration name it takes and the comment rendered
#: above it.
DATA = {
    0: ('Send_At_Subscribe', 'send retained messages at the time of the subscribe [MQTT 5.0]'),
    1: ('Send_At_New_Subscribe', 'send retained messages at subscribe only if the subscription '
                                 'does not currently exist [MQTT 5.0]'),
    2: ('Do_Not_Send', 'do not send retained messages at the time of the subscribe [MQTT 5.0]'),
}  # type: dict[int, tuple[str, str]]


class RetainHandling(Vendor):
    """MQTT Retain Handling Options [MQTT 5.0]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 3'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.mqtt.retain_handling.DATA`).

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
            Enumeration fields and missing fields, the latter resolving option
            3, a protocol error to send.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = {code}')
        miss = [
            '#: a protocol error to send [MQTT 5.0]',
            "return cls._unregistered_member(value, 'Reserved')",
        ]
        return enum, miss


if __name__ == '__main__':
    RetainHandling()
