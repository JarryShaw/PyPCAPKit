# -*- coding: utf-8 -*-
"""ICMP Extended Echo Reply Codes
====================================

.. module:: pcapkit.vendor.icmp.extended_echo_reply_code

This module contains the vendor crawler for **ICMP Extended Echo Reply Codes**,
which is automatically generating
:class:`pcapkit.const.icmp.extended_echo_reply_code.ExtendedEchoReplyCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['ExtendedEchoReplyCode']


class ExtendedEchoReplyCode(Type):
    """ICMP Extended Echo Reply Codes [:rfc:`8335`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-43.csv'


if __name__ == '__main__':
    ExtendedEchoReplyCode()
