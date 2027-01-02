# -*- coding: utf-8 -*-
"""PPP SDCP Configuration Options
====================================

.. module:: pcapkit.vendor.ppp.sdcp_option

This module contains the vendor crawler for **PPP SDCP Configuration Options**,
which is automatically generating :class:`pcapkit.const.ppp.sdcp_option.SDCPOption`.

A value is the Type of a Configuration Option of the Serial Data Control Protocol
(:rfc:`1963#section-4`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

__all__ = ['SDCPOption']


class SDCPOption(OSINLCPOption):
    """PPP SDCP Configuration Options"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-8.csv'


if __name__ == '__main__':
    SDCPOption()
