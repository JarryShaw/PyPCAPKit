# -*- coding: utf-8 -*-
"""ICMP Photuris Codes
=========================

.. module:: pcapkit.vendor.icmp.photuris_code

This module contains the vendor crawler for **ICMP Photuris Codes**, which is
automatically generating
:class:`pcapkit.const.icmp.photuris_code.PhoturisCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['PhoturisCode']


class PhoturisCode(Type):
    """ICMP Photuris Codes [:rfc:`2521`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-40.csv'


if __name__ == '__main__':
    PhoturisCode()
