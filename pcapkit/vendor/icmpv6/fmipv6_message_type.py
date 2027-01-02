# -*- coding: utf-8 -*-
"""FMIPv6 Message Types
==========================

.. module:: pcapkit.vendor.icmpv6.fmipv6_message_type

This module contains the vendor crawler for **FMIPv6 Message Types**,
which is automatically generating
:class:`pcapkit.const.icmpv6.fmipv6_message_type.FMIPv6MessageType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['FMIPv6MessageType']


class FMIPv6MessageType(Vendor):
    """FMIPv6 Message Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-4.csv'


if __name__ == '__main__':
    FMIPv6MessageType()
