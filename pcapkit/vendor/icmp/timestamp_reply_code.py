# -*- coding: utf-8 -*-
"""ICMP Timestamp Reply Codes
================================

.. module:: pcapkit.vendor.icmp.timestamp_reply_code

This module contains the vendor crawler for **ICMP Timestamp Reply Codes**,
which is automatically generating
:class:`pcapkit.const.icmp.timestamp_reply_code.TimestampReplyCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['TimestampReplyCode']


class TimestampReplyCode(Type):
    """ICMP Timestamp Reply Codes [:rfc:`792`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-14.csv'


if __name__ == '__main__':
    TimestampReplyCode()
