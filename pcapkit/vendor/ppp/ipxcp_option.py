# -*- coding: utf-8 -*-
"""PPP (IPXCP) Configuration Options
=======================================

.. module:: pcapkit.vendor.ppp.ipxcp_option

This module contains the vendor crawler for **PPP (IPXCP) Configuration Options**,
which is automatically generating :class:`pcapkit.const.ppp.ipxcp_option.IPXCPOption`.

A value is the Type of a Configuration Option of the IPX Control Protocol
(:rfc:`1552#section-3`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

__all__ = ['IPXCPOption']


class IPXCPOption(OSINLCPOption):
    """PPP (IPXCP) Configuration Options"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-19.csv'


if __name__ == '__main__':
    IPXCPOption()
