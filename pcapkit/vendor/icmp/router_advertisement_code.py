# -*- coding: utf-8 -*-
"""ICMP Router Advertisement Codes
=====================================

.. module:: pcapkit.vendor.icmp.router_advertisement_code

This module contains the vendor crawler for **ICMP Router Advertisement
Codes**, which is automatically generating
:class:`pcapkit.const.icmp.router_advertisement_code.RouterAdvertisementCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['RouterAdvertisementCode']


class RouterAdvertisementCode(Type):
    """ICMP Router Advertisement Codes [:rfc:`1256`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-9.csv'


if __name__ == '__main__':
    RouterAdvertisementCode()
