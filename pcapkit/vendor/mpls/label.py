# -*- coding: utf-8 -*-
"""Base Special-Purpose MPLS Label Values
============================================

.. module:: pcapkit.vendor.mpls.label

This module contains the vendor crawler for **Base Special-Purpose MPLS Label Values**,
which is automatically generating :class:`pcapkit.const.mpls.label.Label`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.vendor.default import Vendor

__all__ = ['Label']


class Label(Vendor):
    """Base Special-Purpose MPLS Label Values"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 15'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/mpls-label-values/special-purpose.csv'

    #: Destination of a bare ``Label`` member; see
    #: :attr:`~pcapkit.vendor.default.Vendor.PROTO_DEST`.
    PROTO_DEST = (ModuleDescriptor('pcapkit.protocols.link.mpls.protocol', 'MPLS'),)


if __name__ == '__main__':
    Label()
