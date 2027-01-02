# -*- coding: utf-8 -*-
"""ICMPv6 Extended Echo Reply Codes
======================================

.. module:: pcapkit.vendor.icmpv6.extended_echo_reply_code

This module contains the vendor crawler for **ICMPv6 Extended Echo Reply
Codes**, which is automatically generating
:class:`pcapkit.const.icmpv6.extended_echo_reply_code.ExtendedEchoReplyCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmpv6.type import Type

__all__ = ['ExtendedEchoReplyCode']


class ExtendedEchoReplyCode(Type):
    """ICMPv6 Extended Echo Reply Codes [:rfc:`8335`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-type-161.csv'


if __name__ == '__main__':
    ExtendedEchoReplyCode()
