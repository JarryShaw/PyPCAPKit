# -*- coding: utf-8 -*-
"""Integrated Services Service Names
=======================================

.. module:: pcapkit.vendor.rsvp.intserv_service

This module contains the vendor crawler for **Integrated Services Service
Names**, which is automatically generating
:class:`pcapkit.const.rsvp.intserv_service.IntServService`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['IntServService']


class IntServService(Vendor):
    """Integrated Services Service Names"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/integ-serv/integ-serv-2.csv'

    def rename(self, name: str, code: str, *, original: Optional[str] = None) -> str:
        """Rename a field, keeping a parenthesised qualifier.

        IANA words value 0 as a parenthesised note alone, and qualifies a
        parameter as ``(local)`` or ``(composed)``, both of which
        :meth:`~pcapkit.vendor.default.Vendor.safe_name` drops; so value 0 is
        ``Unused`` and a qualifier joins its name.

        Args:
            name: Field name.
            code: Field code.
            original: Original field name (extracted from CSV records).

        Returns:
            Revised field name.

        """
        if code == '0':
            return 'Unused'
        return super().rename(re.sub(r'[()]', '', name), code, original=original)


if __name__ == '__main__':
    IntServService()
