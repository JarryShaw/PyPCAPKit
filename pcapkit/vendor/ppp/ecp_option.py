# -*- coding: utf-8 -*-
"""PPP ECP Configuration Option Types
========================================

.. module:: pcapkit.vendor.ppp.ecp_option

This module contains the vendor crawler for **PPP ECP Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.ecp_option.ECPOption`.

A value is the Type of a Configuration Option of the Encryption Control
Protocol (:rfc:`1968#section-4`).

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['ECPOption']


class ECPOption(Vendor):
    """PPP ECP Configuration Option Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-6.csv'


if __name__ == '__main__':
    ECPOption()
