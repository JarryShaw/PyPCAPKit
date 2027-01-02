# -*- coding: utf-8 -*-
"""BGP OPEN Message Error Subcodes
=====================================

.. module:: pcapkit.vendor.bgp.open_message_error

This module contains the vendor crawler for **BGP OPEN Message Error Subcodes**,
which is automatically generating :class:`pcapkit.const.bgp.open_message_error.OpenMessageError`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['OpenMessageError']


class OpenMessageError(Vendor):
    """BGP OPEN Message Error Subcodes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-parameters-6.csv'


if __name__ == '__main__':
    OpenMessageError()
