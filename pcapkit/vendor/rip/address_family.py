# -*- coding: utf-8 -*-
"""RIP Address Family Identifiers
====================================

.. module:: pcapkit.vendor.rip.address_family

This module contains the vendor crawler for **RIP Address Family Identifiers**,
which is automatically generating :class:`pcapkit.const.rip.address_family.AddressFamily`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['AddressFamily']


class AddressFamily(Vendor):
    """RIP Address Family Identifiers"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rip-types/rip-types-3.csv'

    def rename(self, name: str, code: str, *, original: Optional[str] = None) -> str:  # pylint: disable=redefined-outer-name
        """Rename duplicated fields.

        Args:
            name: Field name.
            code: Field code.
            original: Original field name (extracted from CSV records).

        Returns:
            Revised field name, as :meth:`Vendor.rename
            <pcapkit.vendor.default.Vendor.rename>` gives it, but ``Unspecified``
            for ``0``, whose description is a sentence rather than a name.

        """
        if code == '0':
            return 'Unspecified'
        return super().rename(name, code, original=original)


if __name__ == '__main__':
    AddressFamily()
