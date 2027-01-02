# -*- coding: utf-8 -*-
"""ForCES Message Types
==========================

.. module:: pcapkit.vendor.forces.message_type

This module contains the vendor crawler for **ForCES Message Types**,
which is automatically generating
:class:`pcapkit.const.forces.message_type.MessageType`.

The registry is IANA's ``Message Types`` table of the Forwarding and Control
Element Separation (ForCES) parameters, which :rfc:`5810#appendix-A.1`
established for the Message Type, one octet, of the common header
(:rfc:`5810#section-6.1`). Its ``Value`` column is hexadecimal, as are the
columns of every ForCES registry, so :meth:`MessageType.process` reads each code
and range endpoint in base 16, and the other crawlers of
:mod:`pcapkit.vendor.forces` inherit it. Neither IANA nor the RFC lists ``0x10``,
so a code no row covers resolves to an ``Unassigned`` member.

"""
from __future__ import annotations

import csv
import re

from pcapkit.vendor.default import Vendor

__all__ = ['MessageType']


class MessageType(Vendor):
    """ForCES Message Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x00 <= value <= 0xFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/forces/message-types.csv'
    #: Hexadecimal digits a code is written with, the width of its field.
    DIGITS = 2
    #: Whether a code no row covers resolves to an ``Unassigned`` member, as the
    #: registry leaves a gap.
    GAPS = True

    def hexlify(self, code: str) -> str:
        """Write ``code``, a hexadecimal cell, at the width of the field.

        Args:
            code: The code as the registry writes it, such as ``0x0F``.

        Returns:
            The code as ``0x`` and :attr:`DIGITS` upper-case digits.

        """
        return f'0x{int(code, 16):0{self.DIGITS}X}'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        The registry's code column is hexadecimal (``0x0F``, or a range such as
        ``0x15-0x7F``), unlike the decimal columns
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

        if self.GAPS:
            miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    MessageType()
