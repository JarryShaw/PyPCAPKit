# -*- coding: utf-8 -*-
"""Interface Information Object Sub-types
============================================

.. module:: pcapkit.vendor.icmp.interface_information_subtype

This module contains the vendor crawler for **Interface Information Object Sub-types**,
which is automatically generating
:class:`pcapkit.const.icmp.interface_information_subtype.InterfaceInformationSubtype`.

The registry assigns the bits of the C-Type (:rfc:`5837#section-4.1`), so the
enumeration is an ``IntFlag`` of their masks, as :mod:`pcapkit.vendor.tcp.flags`
renders the TCP header flags (:issue:`2310`). The values of the Interface Role
field are :class:`~pcapkit.const.icmp.interface_role.InterfaceRole`.

.. versionadded:: 1.13.0

"""

import csv
import re
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from typing import Callable

__all__ = ['InterfaceInformationSubtype']

#: Constant template of an enumeration of bits, an ``IntFlag``.
LINE = lambda NAME, DOCS, FLAG, ENUM, MODL: f'''\
# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""{(name := DOCS.split(' [', maxsplit=1)[0])}
{'=' * (len(name) + 6)}

.. module:: {MODL.replace('vendor', 'const')}

This module contains the constant enumeration for **{name}**,
which is automatically generated from :class:`{MODL}.{NAME}`.

"""

from typing import TYPE_CHECKING

from aenum import IntFlag

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['{NAME}']


class {NAME}(EnumRegistry, IntFlag):
    """[{NAME}] {DOCS}"""

    {ENUM}

    @classmethod
    def _validate_value(cls, value: 'Any') -> 'None':
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` refuses exactly the
        values :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuses, in the
        same words (:issue:`1816`).

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not ({FLAG}):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: 'int') -> '{NAME}':
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not ({FLAG}):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
'''  # type: Callable[[str, str, str, str, str], str]


class InterfaceInformationSubtype(Vendor):
    """Interface Information Object Sub-types [:rfc:`5837`]"""

    #: Value limit checker. Every octet is a C-Type, a composite of the
    #: Interface Role field and the bits.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-ext-class-2.csv'

    def process(self, data: 'list[str]') -> 'list[str]':  # type: ignore[override]
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields, each the mask of the bits its row assigns, and for a
            row of several bits one per bit too, suffixed with its number, so the
            members declare every bit ``FLAG`` admits. A row described in clauses,
            such as ``Unallocated - allocatable with Standards Action``, is named by
            the first.

        """
        reader = csv.reader(data)
        next(reader)  # header

        enum = []  # type: list[str]
        for item in reader:
            dscp = item[1]
            rfcs = item[2]

            temp = []  # type: list[str]
            for rfc in self.split_references(rfcs):
                if 'RFC' in rfc and re.match(r'\d+', rfc[3:]):
                    temp.append(f'[:rfc:`{rfc[3:]}`]')
                else:
                    temp.append(f'[{rfc}]'.replace('_', ' '))
            tmp1 = f" {''.join(temp)}" if rfcs else ''
            desc = self.wrap_comment(f'{dscp}{tmp1}')

            code = item[0]
            start, _, stop = code.partition('-')
            first, last = int(start), int(stop or start)
            renm = self.rename(dscp.split(' - ', maxsplit=1)[0], code, original=dscp)

            # NOTE: RFC 5837 numbers the C-Type from its top bit, so bits ``a`` to ``b``
            # mask ``(1 << (b - a + 1)) - 1`` shifted by ``7 - b``.
            mask = '1' if first == last else f"0b{'1' * (last - first + 1)}"
            enum.append(f'#: {desc}\n    {renm} = {mask} << {7 - last}')
            if first != last:
                for bit in range(first, last + 1):
                    desc = self.wrap_comment(f'{dscp}, bit {bit}{tmp1}')
                    enum.append(f'#: {desc}\n    {renm}_{bit} = 1 << {7 - bit}')
        return enum

    def context(self, data: 'list[str]') -> 'str':
        """Generate constant context.

        Args:
            data: CSV data.

        Returns:
            Constant context.

        """
        enum = self.process(data)
        ENUM = '\n\n    '.join(map(lambda s: s.rstrip(), enum)).strip()
        return LINE(self.NAME, self.DOCS, self.FLAG, ENUM, self.__module__)


if __name__ == '__main__':
    InterfaceInformationSubtype()
