# -*- coding: utf-8 -*-
"""ICMP Source Quench Codes
==============================

.. module:: pcapkit.vendor.icmp.source_quench_code

This module contains the vendor crawler for **ICMP Source Quench Codes**, which
is automatically generating
:class:`pcapkit.const.icmp.source_quench_code.SourceQuenchCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['SourceQuenchCode']


class SourceQuenchCode(Type):
    """ICMP Source Quench Codes [:rfc:`792`][:rfc:`6633`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-4.csv'


if __name__ == '__main__':
    SourceQuenchCode()
