# -*- coding: utf-8 -*-
"""PPP Banyan Vines Configuration Option Types
=================================================

.. module:: pcapkit.vendor.ppp.bvcp_option

This module contains the vendor crawler for **PPP Banyan Vines Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.bvcp_option.BVCPOption`.

A value is the Type of a Configuration Option of the Banyan VINES Control
Protocol (:rfc:`1763#section-3`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

__all__ = ['BVCPOption']


class BVCPOption(OSINLCPOption):
    """PPP Banyan Vines Configuration Option Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-15.csv'


if __name__ == '__main__':
    BVCPOption()
