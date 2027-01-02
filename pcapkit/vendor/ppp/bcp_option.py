# -*- coding: utf-8 -*-
"""PPP Bridging Configuration Option Types
=============================================

.. module:: pcapkit.vendor.ppp.bcp_option

This module contains the vendor crawler for **PPP Bridging Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.bcp_option.BCPOption`.

A value is the Type of a Configuration Option of the Bridging Control Protocol
(:rfc:`3518#section-5`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

__all__ = ['BCPOption']


class BCPOption(OSINLCPOption):
    """PPP Bridging Configuration Option Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-16.csv'


if __name__ == '__main__':
    BCPOption()
