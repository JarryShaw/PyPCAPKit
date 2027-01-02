# -*- coding: utf-8 -*-
"""ASAP Message Types
========================

.. module:: pcapkit.vendor.rserpool.asap_message_type

This module contains the vendor crawler for **ASAP Message Types**,
which is automatically generating
:class:`pcapkit.const.rserpool.asap_message_type.ASAPMessageType`.

The registry is IANA's ``Aggregate Server Access Protocol (ASAP) Message Types``
table of the Reliable Server Pooling (RSerPool) Parameters, which
:rfc:`5352#section-8.1` established. Its ``Type`` column is hexadecimal, as are the
columns of every RSerPool registry, so :meth:`ASAPMessageType.process` reads each
code and range endpoint in base 16, and the other crawlers of
:mod:`pcapkit.vendor.rserpool` inherit it. A message opens with the type, one
octet (:rfc:`5354#section-4`), and the registry's range rows cover every value
of it.

"""
from __future__ import annotations

import csv
import re

from pcapkit.vendor.default import Vendor

__all__ = ['ASAPMessageType']


class ASAPMessageType(Vendor):
    """ASAP Message Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x00 <= value <= 0xFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters-1.csv'
    #: Hexadecimal digits a code is written with, the width of its field.
    DIGITS = 2

    def hexlify(self, code: str) -> str:
        """Write ``code``, a hexadecimal cell, at the width of the field.

        Args:
            code: The code as the registry writes it, such as ``0x0a``.

        Returns:
            The code as ``0x`` and :attr:`DIGITS` upper-case digits.

        """
        return f'0x{int(code, 16):0{self.DIGITS}X}'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        The registry's code column is hexadecimal (``0x0a``, or a range such as
        ``0x0f-0xff``), unlike the decimal columns
        :meth:`~pcapkit.vendor.default.Vendor.process` parses by default, so this
        reads every code and range endpoint in base 16.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields.

        """
        reader = csv.reader(data)
        next(reader)  # header

        enum = []  # type: list[str]
        miss = []  # type: list[str]
        for item in reader:
            name = item[1]
            rfcs = item[2]

            temp = []  # type: list[str]
            for ref in self.split_references(rfcs):
                if (match := re.fullmatch(r'RFC(\d+)', ref.strip())) is not None:
                    temp.append(f'[:rfc:`{match.group(1)}`]')
                else:
                    temp.append(f'[{ref}]'.replace('_', ' '))
            desc = self.wrap_comment('%s %s' % (  # pylint: disable=consider-using-f-string
                name, ''.join(temp) if rfcs else '',
            ))

            if '-' in item[0]:
                start, stop = item[0].split('-')
                miss.append(f'if {self.hexlify(start)} <= value <= {self.hexlify(stop)}:')
                miss.append(f'    #: {desc}')
                miss.append(f"    return cls._unregistered_member(value, '{self.safe_name(name)}')")
                continue

            code = self.hexlify(item[0])
            renm = self.rename(name, code)
            enum.append(f'#: {desc}\n    {renm} = {code}')
        return enum, miss


if __name__ == '__main__':
    ASAPMessageType()
