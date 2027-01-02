# -*- coding: utf-8 -*-
"""ICMPv6 P-Field Values
===========================

.. module:: pcapkit.vendor.icmpv6.p_field

This module contains the vendor crawler for **ICMPv6 P-Field Values**,
which is automatically generating :class:`pcapkit.const.icmpv6.p_field.PField`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['PField']


class PField(Vendor):
    """ICMPv6 P-Field Values [:rfc:`9685`]"""

    #: Value limit checker. The P-Field is two bits (:rfc:`9685#section-6.5`).
    FLAG = 'isinstance(value, int) and 0 <= value <= 3'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/p-field-values.csv'


if __name__ == '__main__':
    PField()
