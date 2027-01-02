# -*- coding: utf-8 -*-
"""BGP OPEN Optional Parameter Types
=======================================

.. module:: pcapkit.vendor.bgp.optional_parameter

This module contains the vendor crawler for **BGP OPEN Optional Parameter Types**,
which is automatically generating :class:`pcapkit.const.bgp.optional_parameter.OptionalParameter`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['OptionalParameter']


class OptionalParameter(Vendor):
    """BGP OPEN Optional Parameter Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/bgp-parameters/bgp-parameters-11.csv'


if __name__ == '__main__':
    OptionalParameter()
