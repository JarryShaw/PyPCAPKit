# -*- coding: utf-8 -*-
"""ICMP Extension Object Classes
===================================

.. module:: pcapkit.vendor.icmp.extension_class

This module contains the vendor crawler for **ICMP Extension Object Classes**,
which is automatically generating :class:`pcapkit.const.icmp.extension_class.ExtensionClass`.

IANA records no class 0, so ``ExtensionClass(0)`` raises :exc:`ValueError`, while an
object of that class parses with a nameless Class-Num (:issue:`701`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['ExtensionClass']


class ExtensionClass(Vendor):
    """ICMP Extension Object Classes [:rfc:`4884`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-ext-classes.csv'


if __name__ == '__main__':
    ExtensionClass()
