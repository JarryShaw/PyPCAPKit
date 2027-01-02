# -*- coding: utf-8 -*-
"""TCP Encryption Protocol Identifiers
=========================================

.. module:: pcapkit.vendor.tcp.encryption_protocol

This module contains the vendor crawler for **TCP Encryption Protocol Identifiers**,
which is automatically generating :class:`pcapkit.const.tcp.encryption_protocol.EncryptionProtocol`.

The registry is IANA's three-column ``Value, Meaning, Reference`` table of the
TEP identifiers a TCP-ENO suboption carries (:rfc:`8547#section-11`). IANA writes
each value in hex, and the members keep it. The crawler of the MPTCP
``MP_TCPRST`` reason codes, a table of the same shape, subclasses this one.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import csv
import re

from pcapkit.vendor.default import Vendor

__all__ = ['EncryptionProtocol']


class EncryptionProtocol(Vendor):
    """TCP Encryption Protocol Identifiers [:rfc:`8547`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x20 <= value <= 0x7F'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/tcp-parameters/tcp-encryption.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: Registry data.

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
            for rfc in self.split_references(rfcs):
                match = re.fullmatch(r'RFC(?P<rfc>\d+)(, Section (?P<sec>.*?))?', rfc)
                if match is None:
                    temp.append(f'[{rfc}]'.replace('_', ' '))
                elif match.group('sec') is not None:
                    temp.append(f'[:rfc:`{match.group("rfc")}#section-{match.group("sec")}`]')
                else:
                    temp.append(f'[:rfc:`{match.group("rfc")}`]')
            desc = self.wrap_comment(re.sub(r'\r*\n', ' ', f"{name} {''.join(temp)}", flags=re.MULTILINE))

            try:
                code, _ = item[0], int(item[0], base=16)
                renm = self.rename(name, code)
                enum.append(f'#: {desc}\n    {renm} = {code}')
            except ValueError:
                start, stop = item[0].split('-')
                miss.append(f'if {start} <= value <= {stop}:')
                miss.append(f'    #: {desc}')
                miss.append(f"    return cls._unregistered_member(value, '{self.safe_name(name)}')")
        return enum, miss


if __name__ == '__main__':
    EncryptionProtocol()
