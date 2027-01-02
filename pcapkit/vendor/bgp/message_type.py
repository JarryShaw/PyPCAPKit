# -*- coding: utf-8 -*-
"""BGP Message Types
=======================

.. module:: pcapkit.vendor.bgp.message_type

This module contains the vendor crawler for **BGP Message Types**,
which is automatically generating :class:`pcapkit.const.bgp.message_type.MessageType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['MessageType']


class MessageType(Vendor):
    """BGP Message Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-parameters-1.csv'


if __name__ == '__main__':
    MessageType()
