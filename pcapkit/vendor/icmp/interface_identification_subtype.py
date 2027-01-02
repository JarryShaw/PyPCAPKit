# -*- coding: utf-8 -*-
"""Interface Identification Object Sub-types
===============================================

.. module:: pcapkit.vendor.icmp.interface_identification_subtype

This module contains the vendor crawler for **Interface Identification Object Sub-types**,
which is automatically generating
:class:`pcapkit.const.icmp.interface_identification_subtype.InterfaceIdentificationSubtype`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['InterfaceIdentificationSubtype']


class InterfaceIdentificationSubtype(Vendor):
    """Interface Identification Object Sub-types [:rfc:`8335`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-ext-class-3.csv'


if __name__ == '__main__':
    InterfaceIdentificationSubtype()
