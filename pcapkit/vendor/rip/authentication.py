# -*- coding: utf-8 -*-
"""RIP Authentication Types
==============================

.. module:: pcapkit.vendor.rip.authentication

This module contains the vendor crawler for **RIP Authentication Types**,
which is automatically generating :class:`pcapkit.const.rip.authentication.Authentication`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['Authentication']


class Authentication(Vendor):
    """RIP Authentication Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rip-types/rip-types-4.csv'


if __name__ == '__main__':
    Authentication()
