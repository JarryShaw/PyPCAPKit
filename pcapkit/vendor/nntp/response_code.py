# -*- coding: utf-8 -*-
"""NNTP Response Code
========================

.. module:: pcapkit.vendor.nntp.response_code

This module contains the vendor crawler for **NNTP Response Code**,
which is automatically generating :class:`pcapkit.const.nntp.response_code.ResponseCode`.

No registry lists the NNTP response codes: :rfc:`3977#appendix-C` sums up the
base ones, and each extension sums up those it adds. So the crawler reads a
``DATA`` literal transcribed from them, as :mod:`pcapkit.vendor.linux.arphrd`
does (:ref:`const-vendor-pairing`). A code of the ``3DIGIT`` grammar
(:rfc:`3977#section-9.4.1`) with no member is ``Reserved_for_Private_Use`` if
it fits the ``x9x`` pattern (:rfc:`3977#section-3.2`), and ``Unassigned``
otherwise.

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter

__all__ = ['ResponseCode']

#: Each response code mapped to its meaning and the sections summing it up,
#: the codes of :rfc:`3977#appendix-C` and those of STARTTLS (:rfc:`4642`),
#: AUTHINFO (:rfc:`4643`), STREAMING (:rfc:`4644`) and COMPRESS (:rfc:`8054`).
DATA = {
    100: ('Help text follows', (':rfc:`3977#appendix-C`',)),
    101: ('Capabilities list follows', (':rfc:`3977#appendix-C`',)),
    111: ('Server date and time', (':rfc:`3977#appendix-C`',)),
    200: ('Service available, posting allowed', (':rfc:`3977#appendix-C`',)),
    201: ('Service available, posting prohibited', (':rfc:`3977#appendix-C`',)),
    203: ('Streaming permitted', (':rfc:`4644#section-4`',)),
    205: ('Connection closing', (':rfc:`3977#appendix-C`',)),
    206: ('Compression layer activated', (':rfc:`8054#section-6`',)),
    211: ('Group selected, or article numbers follow', (':rfc:`3977#appendix-C`',)),
    215: ('Information follows', (':rfc:`3977#appendix-C`',)),
    220: ('Article follows', (':rfc:`3977#appendix-C`',)),
    221: ('Article headers follow', (':rfc:`3977#appendix-C`',)),
    222: ('Article body follows', (':rfc:`3977#appendix-C`',)),
    223: ('Article exists and selected', (':rfc:`3977#appendix-C`',)),
    224: ('Overview information follows', (':rfc:`3977#appendix-C`',)),
    225: ('Headers follow', (':rfc:`3977#appendix-C`',)),
    230: ('List of new articles follows', (':rfc:`3977#appendix-C`',)),
    231: ('List of new newsgroups follows', (':rfc:`3977#appendix-C`',)),
    235: ('Article transferred OK', (':rfc:`3977#appendix-C`',)),
    238: ('Send article to be transferred', (':rfc:`4644#section-4`',)),
    239: ('Article transferred OK', (':rfc:`4644#section-4`',)),
    240: ('Article received OK', (':rfc:`3977#appendix-C`',)),
    281: ('Authentication accepted', (':rfc:`4643#section-4`',)),
    283: ('Authentication accepted (with success data)', (':rfc:`4643#section-4`',)),
    335: ('Send article to be transferred', (':rfc:`3977#appendix-C`',)),
    340: ('Send article to be posted', (':rfc:`3977#appendix-C`',)),
    381: ('Password required via AUTHINFO PASS command', (':rfc:`4643#section-4`',)),
    382: ('Continue with TLS negotiation', (':rfc:`4642#section-4`',)),
    383: ('Continue with SASL exchange', (':rfc:`4643#section-4`',)),
    400: ('Service not available or no longer available', (':rfc:`3977#appendix-C`',)),
    401: ('The server is in the wrong mode', (':rfc:`3977#appendix-C`',)),
    403: ('Internal fault or problem preventing action being taken', (':rfc:`3977#appendix-C`',)),
    411: ('No such newsgroup', (':rfc:`3977#appendix-C`',)),
    412: ('No newsgroup selected', (':rfc:`3977#appendix-C`',)),
    420: ('Current article number is invalid', (':rfc:`3977#appendix-C`',)),
    421: ('No next article in this group', (':rfc:`3977#appendix-C`',)),
    422: ('No previous article in this group', (':rfc:`3977#appendix-C`',)),
    423: ('No article with that number or in that range', (':rfc:`3977#appendix-C`',)),
    430: ('No article with that message-id', (':rfc:`3977#appendix-C`',)),
    431: ('Transfer not possible; try again later', (':rfc:`4644#section-4`',)),
    435: ('Article not wanted', (':rfc:`3977#appendix-C`',)),
    436: ('Transfer not possible or failed; try again later', (':rfc:`3977#appendix-C`',)),
    437: ('Transfer rejected; do not retry', (':rfc:`3977#appendix-C`',)),
    438: ('Article not wanted', (':rfc:`4644#section-4`',)),
    439: ('Transfer rejected; do not retry', (':rfc:`4644#section-4`',)),
    440: ('Posting not permitted', (':rfc:`3977#appendix-C`',)),
    441: ('Posting failed', (':rfc:`3977#appendix-C`',)),
    480: ('Command unavailable until the client has authenticated itself', (':rfc:`3977#appendix-C`',)),
    481: ('Authentication failed/rejected', (':rfc:`4643#section-4`',)),
    482: ('Authentication commands issued out of sequence or SASL protocol error', (':rfc:`4643#section-4`',)),
    483: ('Command unavailable until suitable privacy has been arranged', (':rfc:`3977#appendix-C`',)),
    500: ('Unknown command', (':rfc:`3977#appendix-C`',)),
    501: ('Syntax error in command', (':rfc:`3977#appendix-C`',)),
    502: ('Service permanently unavailable, or command not permitted', (':rfc:`3977#appendix-C`',)),
    503: ('Feature not supported', (':rfc:`3977#appendix-C`',)),
    504: ('Error in base64-encoding of an argument', (':rfc:`3977#appendix-C`',)),
    580: ('Can not initiate TLS negotiation', (':rfc:`4642#section-4`',)),
}  # type: dict[int, tuple[str, tuple[str, ...]]]


class ResponseCode(Vendor):
    """NNTP Response Code"""

    #: Value limit checker. It is the ``3DIGIT`` of the
    #: ``X-initial-response-content`` grammar (:rfc:`3977#section-9.4.1`).
    FLAG = 'isinstance(value, int) and 0 <= value <= 999'

    def request(self) -> dict[int, tuple[str, tuple[str, ...]]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data (:data:`~pcapkit.vendor.nntp.response_code.DATA`).

        """
        return DATA

    def count(self, data: dict[int, tuple[str, tuple[str, ...]]]) -> Counter[str]:  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(f'CODE_{code}' for code in data)

    def process(self, data: dict[int, tuple[str, tuple[str, ...]]],  # type: ignore[override]
                ) -> tuple[list[str], list[str]]:
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields and missing fields.

        """
        enum = []  # type: list[str]
        miss = [
            'if value // 10 % 10 == 9:',
            '    #: Reserved for private use [:rfc:`3977#section-3.2`]',
            "    return cls._unregistered_member(value, 'Reserved_for_Private_Use')",
            "return cls._unregistered_member(value, 'Unassigned')",
        ]
        for code, (text, cites) in data.items():
            refs = ''.join(f'[{cite}]' for cite in cites)
            enum.append(f'#: {self.wrap_comment(f"{text} {refs}")}\n    CODE_{code} = {code}')
        return enum, miss


if __name__ == '__main__':
    ResponseCode()
