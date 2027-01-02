# -*- coding: utf-8 -*-
"""Reflect All Sub-types
===========================

.. module:: pcapkit.vendor.icmp.reflect_all_subtype

This module contains the vendor crawler for **Reflect All Sub-types**,
which is automatically generating
:class:`pcapkit.const.icmp.reflect_all_subtype.ReflectAllSubtype`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['ReflectAllSubtype']


class ReflectAllSubtype(Vendor):
    """Reflect All Sub-types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-ext-class-6.csv'


if __name__ == '__main__':
    ReflectAllSubtype()
