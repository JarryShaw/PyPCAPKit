# -*- coding: utf-8 -*-
"""NTP Reference Identifier Codes
====================================

.. module:: pcapkit.vendor.ntp.reference_id

This module contains the vendor crawler for **NTP Reference Identifier Codes**,
which is automatically generating :class:`pcapkit.const.ntp.reference_id.ReferenceID`.

An identifier is four octets of ASCII padded on the right with zeros
(:rfc:`9748#section-4.1`), and a member is valued it without the padding. One the
registry does not list, those starting with ``X`` that it reserves for
experimentation and development among them, resolves to an unregistered member
named after it.

"""
from __future__ import annotations

import collections
import csv
import re
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter
    from typing import Callable

__all__ = ['ReferenceID']

#: Constant template of the registry, a ``StrEnum``.
LINE = lambda NAME, DOCS, ENUM, MODL: f'''\
# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""{(name := DOCS.split(' [', maxsplit=1)[0])}
{'=' * (len(name) + 6)}

.. module:: {MODL.replace('vendor', 'const')}

This module contains the constant enumeration for **{name}**,
which is automatically generated from :class:`{MODL}.{NAME}`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import StrEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['{NAME}']


class {NAME}(EnumRegistry, StrEnum):
    """[{NAME}] {DOCS}"""

    {ENUM}

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it is an identifier, as :meth:`_missing_` does.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not one to four printable ASCII
                characters, the four octets of the field without their padding
                (:rfc:`5905#section-7.3`, :rfc:`9748#section-4`).

        """
        if not (isinstance(value, str) and 1 <= len(value) <= 4 and value.isascii() and value.isprintable()):
            raise EnumValueError(f'{{value!r}} is not a valid {{cls.__name__}}')

    @classmethod
    def _missing_(cls, value: str) -> {NAME}:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item. An identifier the registry does not
                list resolves to an unregistered member named after it
                (:issue:`860`).

        """
        if not (isinstance(value, str) and 1 <= len(value) <= 4 and value.isascii() and value.isprintable()):
            raise ValueError(f'{{value!r}} is not a valid {{cls.__name__}}')
        return cls._unregistered_member(value, value)
'''.strip()  # type: Callable[[str, str, str, str], str]


class ReferenceID(Vendor):
    """NTP Reference Identifier Codes"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ntp-parameters/ntp-parameters-1.csv'

    def count(self, data: list[str]) -> Counter[str]:
        """Count field records.

        Args:
            data: CSV data.

        Returns:
            Field recordings.

        """
        reader = csv.reader(data)
        next(reader)  # header
        return collections.Counter(map(lambda item: self.safe_name(item[0]), reader))

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter always empty: the
            template's ``_missing_`` is the same for every registry content.

        Raises:
            ValueError: If an identifier is not one to four upper-case letters
                or digits, as :rfc:`9748#section-4` limits them.

        """
        enum = []  # type: list[str]

        reader = csv.reader(data)
        next(reader)  # header
        for item in reader:
            code, desc, refs = item[0].strip(), item[1].strip(), item[2].strip()
            if re.fullmatch(r'[A-Z0-9]{1,4}', code) is None:
                raise ValueError(f'{code!r} is not one to four upper-case letters or digits')

            cites = []  # type: list[str]
            for ref in self.split_references(refs):
                if (match := re.fullmatch(r'RFC(\d+)(?:, Section ([\d.]+))?', ref.strip())) is not None:
                    section = f'#section-{match.group(2)}' if match.group(2) else ''
                    cites.append(f'[:rfc:`{match.group(1)}{section}`]')
                else:
                    cites.append(f'[{ref}]'.replace('_', ' '))

            text = self.wrap_comment(f'{desc} {"".join(cites)}')
            enum.append(f'#: {text}\n    {self.safe_name(code)} = {code!r}')
        return enum, []

    def context(self, data: list[str]) -> str:
        """Generate constant context.

        Args:
            data: CSV data.

        Returns:
            Constant context.

        """
        enum, _ = self.process(data)
        ENUM = '\n\n    '.join(map(lambda s: s.rstrip(), enum)).strip()
        return LINE(self.NAME, self.DOCS, ENUM, self.__module__)


if __name__ == '__main__':
    ReferenceID()
