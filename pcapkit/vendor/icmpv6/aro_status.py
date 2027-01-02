# -*- coding: utf-8 -*-
"""Address Registration Option Status Values
===============================================

.. module:: pcapkit.vendor.icmpv6.aro_status

This module contains the vendor crawler for **Address Registration Option Status
Values**, which is automatically generating
:class:`pcapkit.const.icmpv6.aro_status.AROStatus`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['AROStatus']


class AROStatus(Vendor):
    """Address Registration Option Status Values [:rfc:`6775`][:rfc:`9010`]"""

    #: Value limit checker. :rfc:`9010#section-8` reduces the values to six bits.
    FLAG = 'isinstance(value, int) and 0 <= value <= 63'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/address-registration.csv'


if __name__ == '__main__':
    AROStatus()
