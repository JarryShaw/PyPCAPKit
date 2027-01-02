# -*- coding: utf-8 -*-
"""Segment Routing Header TLVs
=================================

.. module:: pcapkit.vendor.ipv6.srh_tlv

This module contains the vendor crawler for **Segment Routing Header TLVs**,
which is automatically generating :class:`pcapkit.const.ipv6.srh_tlv.SRHTLV`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['SRHTLV']


class SRHTLV(Vendor):
    """Segment Routing Header TLVs"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ipv6-parameters/segment-routing-header-tlvs.csv'


if __name__ == '__main__':
    SRHTLV()
