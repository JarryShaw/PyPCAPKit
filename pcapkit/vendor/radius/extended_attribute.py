# -*- coding: utf-8 -*-
"""RADIUS Extended Attribute Types
=====================================

.. module:: pcapkit.vendor.radius.extended_attribute

This module contains the vendor crawler for **RADIUS Extended Attribute Types**,
which is automatically generating :class:`pcapkit.const.radius.extended_attribute.ExtendedAttribute`.

It reads the ``Type.Extended-Type`` rows of the RADIUS Attribute Types
registry, the extended spaces of :rfc:`6929#section-10`. A value is the Type
times 256 plus the Extended-Type, as ``0xF101`` for ``241.1``, and the comment
of each member names its identifier and its data type
(:rfc:`8044#section-4.2`).

"""
from __future__ import annotations

import csv
import re

from pcapkit.vendor.radius.attribute import Attribute

__all__ = ['ExtendedAttribute']

#: A ``Type.Extended-Type`` cell, of one Extended-Type or a range of them in braces.
DOTTED = re.compile(r'(?P<type>\d+)\.(?:(?P<code>\d+)|\{(?P<start>\d+)-(?P<stop>\d+)\})')


class ExtendedAttribute(Attribute):
    """RADIUS Extended Attribute Types"""

    #: Value limit checker, the Types 241 to 246 of :rfc:`6929#section-3`.
    FLAG = 'isinstance(value, int) and 0xF100 <= value <= 0xF6FF'

    def rows(self, data: list[str]) -> list[list[str]]:
        """The rows of the registry this crawler reads.

        Args:
            data: CSV data, of ``Value``, ``Description``, ``Data Type`` and
                ``Reference``.

        Returns:
            The value, the name with its identifier and data type in
            parentheses, which :meth:`~pcapkit.vendor.default.Vendor.safe_name`
            drops, and the references of each row of the extended spaces; a
            range of Extended-Types as a range of values.

        """
        reader = csv.reader(data)
        next(reader)  # header
        rows = []  # type: list[list[str]]
        for value, name, dtype, refs in reader:
            match = DOTTED.fullmatch(value)
            if match is None:
                continue
            base = int(match['type']) << 8
            if match['code'] is not None:
                rows.append([str(base | int(match['code'])), f'{name} ({value}, {dtype})', refs])
            else:
                start, stop = base | int(match['start']), base | int(match['stop'])
                rows.append([f'{start}-{stop}', f'{name} ({value})', refs])
        return rows

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, each value in hexadecimal,
            whose high octet is the Type, and the latter resolving each value
            the registry does not list, the Extended-Type ``0`` among them, as
            unassigned.

        """
        enum, miss = super().process(data)
        enum = [re.sub(r'= (\d+)$', lambda match: f'= 0x{int(match[1]):04X}', entry) for entry in enum]
        miss = [re.sub(r'^if (\d+) <= value <= (\d+):$',
                       lambda match: f'if 0x{int(match[1]):04X} <= value <= 0x{int(match[2]):04X}:', line)
                for line in miss]
        return enum, miss


if __name__ == '__main__':
    ExtendedAttribute()
