# -*- coding: utf-8 -*-
"""RSerPool Policy Types
===========================

.. module:: pcapkit.vendor.rserpool.policy_type

This module contains the vendor crawler for **RSerPool Policy Types**,
which is automatically generating
:class:`pcapkit.const.rserpool.policy_type.PolicyType`.

The registry is IANA's ``RSerPool Policy Types`` table, which
:rfc:`5356#section-7.1` established for the Policy Type, four octets, of a Pool
Member Selection Policy parameter (:rfc:`5354#section-3.8`).

"""
from __future__ import annotations

from pcapkit.vendor.rserpool.asap_message_type import ASAPMessageType

__all__ = ['PolicyType']


class PolicyType(ASAPMessageType):
    """RSerPool Policy Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x00000000 <= value <= 0xFFFFFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters-6.csv'
    #: Hexadecimal digits a code is written with, the width of its field.
    DIGITS = 8


if __name__ == '__main__':
    PolicyType()
