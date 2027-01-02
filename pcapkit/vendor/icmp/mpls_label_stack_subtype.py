# -*- coding: utf-8 -*-
"""MPLS Label Stack Class Sub-types
======================================

.. module:: pcapkit.vendor.icmp.mpls_label_stack_subtype

This module contains the vendor crawler for **MPLS Label Stack Class Sub-types**,
which is automatically generating
:class:`pcapkit.const.icmp.mpls_label_stack_subtype.MPLSLabelStackSubtype`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['MPLSLabelStackSubtype']


class MPLSLabelStackSubtype(Vendor):
    """MPLS Label Stack Class Sub-types [:rfc:`4950`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-ext-class-1.csv'


if __name__ == '__main__':
    MPLSLabelStackSubtype()
