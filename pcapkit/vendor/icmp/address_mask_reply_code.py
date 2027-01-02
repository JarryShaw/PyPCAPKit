# -*- coding: utf-8 -*-
"""ICMP Address Mask Reply Codes
===================================

.. module:: pcapkit.vendor.icmp.address_mask_reply_code

This module contains the vendor crawler for **ICMP Address Mask Reply Codes**,
which is automatically generating
:class:`pcapkit.const.icmp.address_mask_reply_code.AddressMaskReplyCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['AddressMaskReplyCode']


class AddressMaskReplyCode(Type):
    """ICMP Address Mask Reply Codes [:rfc:`950`][:rfc:`6918`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-18.csv'


if __name__ == '__main__':
    AddressMaskReplyCode()
