# -*- coding: utf-8 -*-
"""ICMP Time Exceeded Codes
==============================

.. module:: pcapkit.vendor.icmp.time_exceeded_code

This module contains the vendor crawler for **ICMP Time Exceeded Codes**,
which is automatically generating
:class:`pcapkit.const.icmp.time_exceeded_code.TimeExceededCode`.

.. versionchanged:: 1.13.0

   Subclasses :class:`~pcapkit.vendor.icmp.type.Type`, so the Unassigned fill
   is generated after IANA's ranges rather than ahead of them (:issue:`3778`).

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['TimeExceededCode']


class TimeExceededCode(Type):
    """ICMP Time Exceeded Codes [:rfc:`792`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-11.csv'


if __name__ == '__main__':
    TimeExceededCode()
