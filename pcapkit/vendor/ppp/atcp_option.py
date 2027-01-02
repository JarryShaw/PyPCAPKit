# -*- coding: utf-8 -*-
"""PPP ATCP Configuration Option Types
=========================================

.. module:: pcapkit.vendor.ppp.atcp_option

This module contains the vendor crawler for **PPP ATCP Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.atcp_option.ATCPOption`.

A value is the Type of a Configuration Option of the AppleTalk Control Protocol
(:rfc:`1378#section-3`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

__all__ = ['ATCPOption']


class ATCPOption(OSINLCPOption):
    """PPP ATCP Configuration Option Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-13.csv'


if __name__ == '__main__':
    ATCPOption()
