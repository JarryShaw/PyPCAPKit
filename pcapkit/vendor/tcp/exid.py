# -*- coding: utf-8 -*-
"""TCP Experimental Option Experiment Identifiers
====================================================

.. module:: pcapkit.vendor.tcp.exid

This module contains the vendor crawler for **TCP Experimental Option Experiment Identifiers**,
which is automatically generating :class:`pcapkit.const.tcp.exid.ExID`.

The registry is IANA's ``Value, Protocol, Description, Reference`` table of the
ExIDs that TCP's experimental options and UDP's share (:rfc:`6994#section-3`,
:rfc:`9868`), of which the rows naming TCP are kept. IANA writes each value in
hex, of 16 or 32 bits, and the members keep it. A description's trailing
footnote marker, as TCP-ENO's ``[2]``, is dropped.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import collections
import csv
import re
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ExID']


class ExID(Vendor):
    """TCP Experimental Option Experiment Identifiers [:rfc:`6994`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFFFFFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/tcp-parameters/tcp-udp-exids.csv'

    @staticmethod
    def rows(data: list[str]) -> list[tuple[str, str, str]]:
        """The registry's rows for TCP.

        Args:
            data: Registry data.

        Returns:
            Each row's value, description without its footnote marker, and
            references.

        """
        reader = csv.reader(data)
        next(reader)  # header
        return [(item[0], re.sub(r'\s*\[\d+\]\Z', '', item[2]), item[3])
                for item in reader if 'TCP' in re.split(r'\W+', item[1])]

    def count(self, data: list[str]) -> Counter[str]:
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for _, name, _ in self.rows(data))

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields.

        """
        enum = []  # type: list[str]
        for code, name, rfcs in self.rows(data):
            temp = []  # type: list[str]
            for rfc in self.split_references(rfcs):
                match = re.fullmatch(r'RFC(?P<rfc>\d+)', rfc)
                temp.append(f'[{rfc}]'.replace('_', ' ') if match is None else f'[:rfc:`{match.group("rfc")}`]')
            desc = self.wrap_comment(re.sub(r'\r*\n', ' ', f"{name} {''.join(temp)}", flags=re.MULTILINE))
            enum.append(f'#: {desc}\n    {self.rename(name, code)} = {code}')
        return enum, []


if __name__ == '__main__':
    ExID()
