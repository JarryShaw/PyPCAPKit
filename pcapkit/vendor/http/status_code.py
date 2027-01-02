# -*- coding: utf-8 -*-
"""HTTP Status Code
======================

.. module:: pcapkit.vendor.http.status_code

This module contains the vendor crawler for **HTTP Status Code**,
which is automatically generating :class:`pcapkit.const.http.status_code.StatusCode`.

"""
from __future__ import annotations

import csv
import re
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor, render_missing

if TYPE_CHECKING:
    from typing import Callable

__all__ = ['StatusCode']


#: Default constant template of enumeration registry from IANA CSV.
LINE = lambda NAME, DOCS, FLAG, ENUM, MISS, MODL: f'''\
# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
# pylint: disable=line-too-long,consider-using-f-string
"""{(name := DOCS.split(' [', maxsplit=1)[0])}
{'=' * (len(name) + 6)}

.. module:: {MODL.replace('vendor', 'const')}

This module contains the constant enumeration for **{name}**,
which is automatically generated from :class:`{MODL}.{NAME}`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any, Type

__all__ = ['{NAME}']


class {NAME}(EnumRegistry, IntEnum):
    """[{NAME}] {DOCS}"""

    if TYPE_CHECKING:
        #: Status message.
        message: str

    def __new__(cls, value: int, message: str = '(Unknown)') -> Type[{NAME}]:
        """Create a member from a registry row.

        Args:
            value: Status code.
            message: Status message.

        """
        obj = int.__new__(cls, value)
        obj._value_ = value

        obj.message = message

        return obj

    def __repr__(self) -> str:
        return f'<{{self.__class__.__name__}} [{{self._value_}}]>'

    def __str__(self) -> str:
        """Show the status code with its message, as ``[code] message``."""
        return "[%s] %s" % (self._value_, self.message)

    {ENUM}

    @classmethod
    def _unregistered_member(cls, value: int, name: str) -> {NAME}:
        """Build a member absent from this registry's own lookup tables.

        Reconstructs :attr:`message` the same way :meth:`__new__` would,
        rather than leaving it unset --
        :meth:`~pcapkit.corekit.enum.EnumRegistry._unregistered_member`
        bypasses :meth:`__new__` entirely
        (it calls :class:`int`'s directly), so :attr:`message` would
        otherwise be missing from the result and :meth:`__str__` would raise
        on it.

        Args:
            value: Value to get enum item.
            name: Bare label for the unregistered member, per the ranged
                mint/unmint criterion.

        """
        obj = super()._unregistered_member(value, name)
        obj.message = name
        return obj

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it is a three-digit status code.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with the range check :meth:`_missing_` makes, and the message it
        raises, so :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). That range is ``0``-``999``
        rather than the registry's own, since :meth:`_missing_` resolves a code
        outside the registry to ``Unknown`` rather than refusing it.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not an :class:`int` in
                ``0``-``999``. A :exc:`ValueError`, so an ``except ValueError``
                caller is unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 999):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> {NAME}:
        """Lookup function used when value is not found.

        A status code is three digits (:rfc:`9112#section-4`), so every value
        from 0 to 999 can arrive on the wire: one within the registry's range
        resolves through its unassigned ranges, any other to ``Unknown``.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 999):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if not ({FLAG}):
            #: Unknown
            return cls._unregistered_member(value, 'Unknown')
        {MISS}
        {'' if (test := ''.join(MISS.splitlines()[-1:])).startswith('return') or test[8:].startswith('return') else 'return super()._missing_(value)'}
'''.strip()  # type: Callable[[str, str, str, str, str, str], str]


class StatusCode(Vendor):
    """HTTP Status Code"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 100 <= value <= 599'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/http-status-codes/http-status-codes-1.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields.

        """
        reader = csv.reader(data)
        next(reader)

        enum = []  # type: list[str]
        miss = []  # type: list[str]
        for item in reader:
            name = item[1]
            rfcs = item[2]

            temp = []  # type: list[str]
            for rfc in self.split_references(rfcs):
                if 'RFC' in rfc and re.match(r'\d+', rfc[3:]):
                    #temp.append(f'[{rfc[:3]} {rfc[3:]}]')
                    temp_split = rfc[3:].split(', ', maxsplit=1)
                    if len(temp_split) > 1:
                        temp.append(f'[:rfc:`{temp_split[0]}#{temp_split[1].lower()}`]'.replace(' ', '-'))
                    else:
                        temp.append(f'[:rfc:`{temp_split[0]}`]')
                else:
                    temp.append(f'[{rfc}]'.replace('_', ' '))
            desc = self.wrap_comment(re.sub(r'\r*\n', ' ', '%s %s' % (  # pylint: disable=consider-using-f-string
                name, ''.join(temp) if rfcs else '',
            ), flags=re.MULTILINE))

            try:
                code, _ = item[0], int(item[0])
                if name != '(Unused)':
                    name = re.sub(r'\(.*\)', '', name).strip()

                pres = f'CODE_{code} = {code}, {name!r}'
                sufs = f'#: {desc}'

                #if len(pres) > 74:
                #    sufs = f"\n{' '*80}{sufs}"

                #enum.append(f'{pres.ljust(76)}{sufs}')
                enum.append(f'{sufs}\n    {pres}')
            except ValueError:
                start, stop = item[0].split('-')

                miss.append(f'if {start} <= value <= {stop}:')
                miss.append(f'    #: {desc}')
                miss.append(f"    return cls._unregistered_member(value, {name!r})")
        return enum, miss

    def context(self, data: list[str]) -> str:
        """Generate constant context.

        .. versionchanged:: 1.13.0

           Renders the ``_missing_`` body with
           :func:`~pcapkit.vendor.default.render_missing`, so a wrapped comment's
           continuation keeps its comment's indent there rather than a member's
           (:issue:`3741`).

        Args:
            data: CSV data.

        Returns:
            Constant context.

        """
        enum, miss = self.process(data)

        ENUM = '\n\n    '.join(map(lambda s: s.rstrip(), enum)).strip()
        MISS = render_missing(miss)

        return LINE(self.NAME, self.DOCS, self.FLAG, ENUM, MISS, self.__module__)


if __name__ == '__main__':
    StatusCode()
