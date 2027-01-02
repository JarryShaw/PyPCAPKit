# -*- coding: utf-8 -*-
"""ICMP Alternate Host Address Codes
=======================================

.. module:: pcapkit.vendor.icmp.alternate_host_address_code

This module contains the vendor crawler for **ICMP Alternate Host Address
Codes**, which is automatically generating
:class:`pcapkit.const.icmp.alternate_host_address_code.AlternateHostAddressCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['AlternateHostAddressCode']


class AlternateHostAddressCode(Type):
    """ICMP Alternate Host Address Codes [:rfc:`6918`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-6.csv'


if __name__ == '__main__':
    AlternateHostAddressCode()
