# -*- coding: utf-8 -*-
"""EAP Packet Codes
======================

.. module:: pcapkit.vendor.eap.code

This module contains the vendor crawler for **EAP Packet Codes**,
which is automatically generating :class:`pcapkit.const.eap.code.Code`.

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['Code']


class Code(Vendor):
    """EAP Packet Codes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/eap-numbers/eap-numbers-1.csv'


if __name__ == '__main__':
    Code()
