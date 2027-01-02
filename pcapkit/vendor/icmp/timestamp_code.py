# -*- coding: utf-8 -*-
"""ICMP Timestamp Codes
==========================

.. module:: pcapkit.vendor.icmp.timestamp_code

This module contains the vendor crawler for **ICMP Timestamp Codes**, which is
automatically generating
:class:`pcapkit.const.icmp.timestamp_code.TimestampCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['TimestampCode']


class TimestampCode(Type):
    """ICMP Timestamp Codes [:rfc:`792`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-13.csv'


if __name__ == '__main__':
    TimestampCode()
