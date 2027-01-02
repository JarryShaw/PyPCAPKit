# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 31 Alarms
================================

.. module:: pcapkit.vendor.rsvp.alarms_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 31 Alarms**,
which is automatically generating
:class:`pcapkit.const.rsvp.alarms_sub_code.AlarmsSubCode`.

IANA's registry of Error Code 31 lists no value of its own: its values are those of
the ``IANAItuProbableCause`` textual convention of the IANA-ITU-ALARM-TC-MIB module
(:rfc:`3877`, :rfc:`4783`), which IANA serves as the module's plain SMIv2 text. So the
crawler reads that convention's ``SYNTAX INTEGER`` enumeration, each ``name (value)``
a member, and the blocks of values its description and comments reserve, as
``Reserved``.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
import re
from typing import TYPE_CHECKING

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

if TYPE_CHECKING:
    from collections import Counter
    from typing import Optional

__all__ = ['AlarmsSubCode']

#: An enumeration of the textual convention, with its name and value.
ENTRY = re.compile(r'^\s*([a-zA-Z][\w-]*)\s*\(\s*(\d+)\s*\)\s*,?\s*$')
#: A value, or a block of values, its description or a comment reserves.
RESERVED = re.compile(r'[Vv]alues? (?:of )?(\d+)(?:-(\d+))? (?:is|are) reserved for '
                      r'(special purposes|[\w ]+? probable causes)')


class AlarmsSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 31 Alarms"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ianaitualarmtc-mib/ianaitualarmtc-mib'

    @staticmethod
    def _convention(data: list[str]) -> list[str]:
        """Lines of ``IANAItuProbableCause``, to the end of its enumeration."""
        start = next(index for index, line in enumerate(data) if line.strip().startswith('IANAItuProbableCause'))
        stop = next(index for index in range(start, len(data)) if data[index].strip() == '}')
        return data[start:stop]

    def request(self, text: Optional[str] = None) -> list[str]:
        """Split the module's text into lines.

        Args:
            text: Context from :attr:`~pcapkit.vendor.default.Vendor.LINK`.

        Returns:
            Lines of the module.

        """
        if text is None:
            return []
        return text.splitlines()

    def count(self, data: list[str]) -> Counter[str]:
        """Count the names of the enumeration.

        Args:
            data: Lines of the module.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(match.group(1)) for match in map(ENTRY.match, self._convention(data))
                                   if match is not None)

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process the module's text.

        Args:
            data: Lines of the module.

        Returns:
            Enumeration fields and missing fields, the latter resolving each
            value the convention does not list as unassigned.

        """
        lines = self._convention(data)
        enum = []  # type: list[str]
        for match in filter(None, map(ENTRY.match, lines)):
            name, code = match.groups()
            enum.append(f'#: {name} [:rfc:`3877`]\n    {self.rename(name, code)} = {code}')

        # NOTE: A comment runs over the lines after it, so the reserved blocks are read off the joined text.
        text = ' '.join(line.strip().lstrip('-').strip() for line in lines)
        miss = []  # type: list[str]
        # NOTE: The description reserves value 0 twice, so each block is taken once.
        for (start, stop), desc in dict(((start, stop or start), desc)
                                        for start, stop, desc in RESERVED.findall(text)).items():
            miss.append(f'if {start} <= value <= {stop}:')
            miss.append(f'    #: Reserved for {desc}')
            miss.append("    return cls._unregistered_member(value, 'Reserved')")
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss


if __name__ == '__main__':
    AlarmsSubCode()
