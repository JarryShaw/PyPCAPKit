# -*- coding: utf-8 -*-
"""ICMP Information Request Codes
====================================

.. module:: pcapkit.vendor.icmp.information_request_code

This module contains the vendor crawler for **ICMP Information Request Codes**,
which is automatically generating
:class:`pcapkit.const.icmp.information_request_code.InformationRequestCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['InformationRequestCode']


class InformationRequestCode(Type):
    """ICMP Information Request Codes [:rfc:`792`][:rfc:`6918`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-15.csv'


if __name__ == '__main__':
    InformationRequestCode()
