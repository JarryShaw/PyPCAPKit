# -*- coding: utf-8 -*-
"""ICMP Information Reply Codes
==================================

.. module:: pcapkit.vendor.icmp.information_reply_code

This module contains the vendor crawler for **ICMP Information Reply Codes**,
which is automatically generating
:class:`pcapkit.const.icmp.information_reply_code.InformationReplyCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['InformationReplyCode']


class InformationReplyCode(Type):
    """ICMP Information Reply Codes [:rfc:`792`][:rfc:`6918`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-16.csv'


if __name__ == '__main__':
    InformationReplyCode()
