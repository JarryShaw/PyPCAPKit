# -*- coding: utf-8 -*-
"""ICMP Redirect Codes
=========================

.. module:: pcapkit.vendor.icmp.redirect_code

This module contains the vendor crawler for **ICMP Redirect Codes**, which is
automatically generating
:class:`pcapkit.const.icmp.redirect_code.RedirectCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmp.type import Type

__all__ = ['RedirectCode']


class RedirectCode(Type):
    """ICMP Redirect Codes [:rfc:`792`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-codes-5.csv'


if __name__ == '__main__':
    RedirectCode()
