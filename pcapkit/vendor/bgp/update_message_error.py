# -*- coding: utf-8 -*-
"""BGP UPDATE Message Error Subcodes
=======================================

.. module:: pcapkit.vendor.bgp.update_message_error

This module contains the vendor crawler for **BGP UPDATE Message Error Subcodes**,
which is automatically generating :class:`pcapkit.const.bgp.update_message_error.UpdateMessageError`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['UpdateMessageError']


class UpdateMessageError(Vendor):
    """BGP UPDATE Message Error Subcodes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-parameters-7.csv'


if __name__ == '__main__':
    UpdateMessageError()
