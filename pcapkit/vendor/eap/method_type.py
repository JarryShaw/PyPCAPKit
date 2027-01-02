# -*- coding: utf-8 -*-
"""EAP Method Types
======================

.. module:: pcapkit.vendor.eap.method_type

This module contains the vendor crawler for **EAP Method Types**,
which is automatically generating :class:`pcapkit.const.eap.method_type.MethodType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['MethodType']


class MethodType(Vendor):
    """EAP Method Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 4294967295'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/eap-numbers/eap-numbers-4.csv'

    def rename(self, name: str, code: str, *, original: Optional[str] = None) -> str:  # pylint: disable=redefined-outer-name
        """Rename duplicated fields.

        Args:
            name: Field name.
            code: Field code.
            original: Original field name (extracted from CSV records).

        Returns:
            Revised field name, as :meth:`Vendor.rename
            <pcapkit.vendor.default.Vendor.rename>` gives it, with a prime spelled
            out: ``EAP-AKA'`` (type 50) would otherwise read as ``EAP_AKA``, which
            is EAP-AKA's name rather than its own.

        """
        return super().rename(name.replace("'", '_prime'), code, original=original)


if __name__ == '__main__':
    MethodType()
