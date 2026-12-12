# -*- coding: utf-8 -*-
"""NTP Extension Field Types
===============================

.. module:: pcapkit.vendor.ntp.extension_field

This module contains the vendor crawler for **NTP Extension Field Types**,
which is automatically generating :class:`pcapkit.const.ntp.extension_field.ExtensionField`.

The registry gives Autokey Message Request and NTS Cookie the same Field Type,
``0x0204``, which :rfc:`9748#section-4.3` keeps since the rest of the message tells
them apart, so the second is an alias of the first. A Field Type the registry does
not assign resolves to an unregistered member, as a host ignores an extension
field of an unknown type (:rfc:`7822#section-3`).

"""

import csv
import re
import sys

from pcapkit.vendor.default import Vendor

__all__ = ['ExtensionField']


class ExtensionField(Vendor):
    """NTP Extension Field Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ntp-parameters/ntp-parameters-3.csv'

    def process(self, data: 'list[str]') -> 'tuple[list[str], list[str]]':
        """Process CSV data.

        The registry's ``Field Type`` column is hexadecimal (``0x0104``, or a range
        such as ``0xF000-0xFFFF``), unlike the decimal columns
        :meth:`~pcapkit.vendor.default.Vendor.process` parses by default, so this
        overrides it to read every code and range endpoint with :func:`int` in
        base 16.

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
                if (match := re.fullmatch(r'RFC(\d+)(?:, Section ([\d.]+))?', ref.strip())) is not None:
                    section = f'#section-{match.group(2)}' if match.group(2) else ''
                    temp.append(f'[:rfc:`{match.group(1)}{section}`]')
                else:
                    temp.append(f'[{ref}]'.replace('_', ' '))
            desc = self.wrap_comment('%s %s' % (  # pylint: disable=consider-using-f-string
                name, ''.join(temp) if rfcs else '',
            ))

            if '-' in item[0]:
                start, stop = item[0].split('-')
                miss.append(f'if {int(start, 16):#06x} <= value <= {int(stop, 16):#06x}:')
                miss.append(f'    #: {desc}')
                miss.append(f"    return cls._unregistered_member(value, '{self.safe_name(name)}')")
                continue

            code = f'{int(item[0], 16):#06x}'
            renm = self.rename(name, code)
            enum.append(f'#: {desc}\n    {renm} = {code}')

        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    sys.exit(ExtensionField())  # type: ignore[arg-type]
