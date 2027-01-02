# -*- coding: utf-8 -*-
"""BGP Message Header Error Subcodes
=======================================

.. module:: pcapkit.vendor.bgp.message_header_error

This module contains the vendor crawler for **BGP Message Header Error Subcodes**,
which is automatically generating :class:`pcapkit.const.bgp.message_header_error.MessageHeaderError`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['MessageHeaderError']


class MessageHeaderError(Vendor):
    """BGP Message Header Error Subcodes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-parameters-5.csv'


if __name__ == '__main__':
    MessageHeaderError()
