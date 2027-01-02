# -*- coding: utf-8 -*-
"""ICMPv6 Extended Echo Request Codes
========================================

.. module:: pcapkit.vendor.icmpv6.extended_echo_request_code

This module contains the vendor crawler for **ICMPv6 Extended Echo
Request Codes**, which is automatically generating
:class:`pcapkit.const.icmpv6.extended_echo_request_code.ExtendedEchoRequestCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmpv6.type import Type

__all__ = ['ExtendedEchoRequestCode']


class ExtendedEchoRequestCode(Type):
    """ICMPv6 Extended Echo Request Codes [:rfc:`8335`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-type-160.csv'


if __name__ == '__main__':
    ExtendedEchoRequestCode()
