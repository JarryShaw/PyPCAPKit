# -*- coding: utf-8 -*-
"""BGP Capability Codes
==========================

.. module:: pcapkit.vendor.bgp.capability

This module contains the vendor crawler for **BGP Capability Codes**,
which is automatically generating :class:`pcapkit.const.bgp.capability.Capability`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['Capability']


class Capability(Vendor):
    """BGP Capability Codes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/capability-codes/capability-codes-2.csv'


if __name__ == '__main__':
    Capability()
