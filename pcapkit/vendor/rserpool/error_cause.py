# -*- coding: utf-8 -*-
"""RSerPool Error Causes
===========================

.. module:: pcapkit.vendor.rserpool.error_cause

This module contains the vendor crawler for **RSerPool Error Causes**,
which is automatically generating
:class:`pcapkit.const.rserpool.error_cause.ErrorCause`.

The registry is IANA's ``RSerPool Error Causes`` table, which
:rfc:`5354#section-5.2` established for the Cause Code, two octets, of a cause in
an Operation Error parameter (:rfc:`5354#section-3.12`).

"""
from __future__ import annotations

from pcapkit.vendor.rserpool.asap_message_type import ASAPMessageType

__all__ = ['ErrorCause']


class ErrorCause(ASAPMessageType):
    """RSerPool Error Causes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters-5.csv'
    #: Hexadecimal digits a code is written with, the width of its field.
    DIGITS = 4


if __name__ == '__main__':
    ErrorCause()
