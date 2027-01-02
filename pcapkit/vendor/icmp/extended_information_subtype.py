# -*- coding: utf-8 -*-
"""Extended Information Sub-types
====================================

.. module:: pcapkit.vendor.icmp.extended_information_subtype

This module contains the vendor crawler for **Extended Information Sub-types**,
which is automatically generating
:class:`pcapkit.const.icmp.extended_information_subtype.ExtendedInformationSubtype`.

The registry lists no range past its sub-types, so a value no row covers
raises :exc:`ValueError`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['ExtendedInformationSubtype']


class ExtendedInformationSubtype(Vendor):
    """Extended Information Sub-types [:rfc:`8883`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-ext-class-4.csv'


if __name__ == '__main__':
    ExtendedInformationSubtype()
