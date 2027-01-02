# -*- coding: utf-8 -*-
"""Extended Special-Purpose MPLS Label Values
================================================

.. module:: pcapkit.vendor.mpls.extended_label

This module contains the vendor crawler for **Extended Special-Purpose MPLS Label Values**,
which is automatically generating :class:`pcapkit.const.mpls.extended_label.ExtendedLabel`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['ExtendedLabel']


class ExtendedLabel(Vendor):
    """Extended Special-Purpose MPLS Label Values"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 1048575'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/mpls-label-values/extended.csv'

    def safe_name(self, name: str) -> str:
        """Convert enumeration name to :class:`enum.Enum` friendly.

        Args:
            name: original enumeration name

        Returns:
            Converted enumeration name, of the text before the first full stop:
            the registry describes a reserved range in sentences, such as
            ``Reserved. Never to be made available for allocation.``, whose
            first names it, as :mod:`pcapkit.vendor.pcapng.block_type` names a
            block type.

        """
        return super().safe_name(name.split('.', maxsplit=1)[0])


if __name__ == '__main__':
    ExtendedLabel()
