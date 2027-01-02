# -*- coding: utf-8 -*-
"""BGP Error (Notification) Codes
====================================

.. module:: pcapkit.vendor.bgp.error_code

This module contains the vendor crawler for **BGP Error (Notification) Codes**,
which is automatically generating :class:`pcapkit.const.bgp.error_code.ErrorCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['ErrorCode']


class ErrorCode(Vendor):
    """BGP Error (Notification) Codes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-parameters-3.csv'


if __name__ == '__main__':
    ErrorCode()
