# -*- coding: utf-8 -*-
"""RADIUS Attribute Types
============================

.. module:: pcapkit.vendor.radius.attribute

This module contains the vendor crawler for **RADIUS Attribute Types**,
which is automatically generating :class:`pcapkit.const.radius.attribute.Attribute`.

The registry lists the standard space and, as ``Type.Extended-Type``, the
extended spaces of :rfc:`6929#section-10`; this crawler reads the former, and
:mod:`pcapkit.vendor.radius.extended_attribute` the latter. The comment of each
member names its data type (:rfc:`8044#section-4.2`).

"""
from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['Attribute']


class Attribute(Vendor):
    """RADIUS Attribute Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-2.csv'

    def rows(self, data: list[str]) -> list[list[str]]:
        """The rows of the registry this crawler reads.

        Args:
            data: CSV data, of ``Value``, ``Description``, ``Data Type`` and
                ``Reference``.

        Returns:
            The value, the name with its data type in parentheses, which
            :meth:`~pcapkit.vendor.default.Vendor.safe_name` drops, and the
            references of each row of the standard space.

        """
        reader = csv.reader(data)
        next(reader)  # header
        return [[value, f'{name} ({dtype})' if dtype else name, refs]
                for value, name, dtype, refs in reader if '.' not in value]

    def table(self, data: list[str]) -> list[str]:
        """:meth:`rows` as the CSV data of ``Value``, ``Description`` and ``Reference``.

        Args:
            data: CSV data.

        Returns:
            CSV data, as :meth:`~pcapkit.vendor.default.Vendor.process` reads it.

        """
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator='\r\n')
        writer.writerow(['Value', 'Description', 'Reference'])
        writer.writerows(self.rows(data))
        return buffer.getvalue().strip().split('\r\n')

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving each
            value the registry does not list as unassigned.

        """
        enum, miss = super().process(self.table(data))
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss

    def count(self, data: list[str]) -> Counter[str]:
        """Count field records.

        Args:
            data: CSV data.

        Returns:
            Field recordings.

        """
        return super().count(self.table(data))


if __name__ == '__main__':
    Attribute()
