# -*- coding: utf-8 -*-
"""PPP TNCP Configuration Option Types
=========================================

.. module:: pcapkit.vendor.ppp.tncp_option

This module contains the vendor crawler for **PPP TNCP Configuration Option Types**,
which is automatically generating :class:`pcapkit.const.ppp.tncp_option.TNCPOption`.

A value is the Type of a Configuration Option of the TRILL Network Control
Protocol, which defines none but type 0, the Vendor-Specific option of
:rfc:`2153#section-2.1` (:rfc:`6361#section-5`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption

__all__ = ['TNCPOption']


class TNCPOption(OSINLCPOption):
    """PPP TNCP Configuration Option Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ppp-numbers/ppp-numbers-5.csv'


if __name__ == '__main__':
    TNCPOption()
