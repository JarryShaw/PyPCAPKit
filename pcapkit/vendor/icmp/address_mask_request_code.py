# -*- coding: utf-8 -*-
"""ICMP Address Mask Request Codes
=====================================

.. module:: pcapkit.vendor.icmp.address_mask_request_code

This module contains the vendor crawler for **ICMP Address Mask Request
Codes**, which is automatically generating
:class:`pcapkit.const.icmp.address_mask_request_code.AddressMaskRequestCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['AddressMaskRequestCode']


class AddressMaskRequestCode(Type):
    """ICMP Address Mask Request Codes [:rfc:`950`][:rfc:`6918`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-17.csv'


if __name__ == '__main__':
    AddressMaskRequestCode()
