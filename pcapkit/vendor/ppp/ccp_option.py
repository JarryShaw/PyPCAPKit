# -*- coding: utf-8 -*-
"""PPP CCP Configuration Option Types
========================================

.. module:: pcapkit.vendor.ppp.ccp_option

This module contains the vendor crawler for **PPP CCP Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.ccp_option.CCPOption`.

A value is the Type of a Configuration Option of the Compression Control
Protocol (:rfc:`1962#section-4`).

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['CCPOption']


class CCPOption(Vendor):
    """PPP CCP Configuration Option Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-7.csv'


if __name__ == '__main__':
    CCPOption()
