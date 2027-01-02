# -*- coding: utf-8 -*-
"""ICMP Extended Echo Request Codes
======================================

.. module:: pcapkit.vendor.icmp.extended_echo_request_code

This module contains the vendor crawler for **ICMP Extended Echo Request
Codes**, which is automatically generating
:class:`pcapkit.const.icmp.extended_echo_request_code.ExtendedEchoRequestCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['ExtendedEchoRequestCode']


class ExtendedEchoRequestCode(Type):
    """ICMP Extended Echo Request Codes [:rfc:`8335`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-42.csv'


if __name__ == '__main__':
    ExtendedEchoRequestCode()
