# -*- coding: utf-8 -*-
"""L2F_CLOSE Reasons
=======================

.. module:: pcapkit.vendor.l2f.close_reason

This module contains the vendor crawler for **L2F_CLOSE Reasons**,
which is automatically generating :class:`pcapkit.const.l2f.close_reason.CloseReason`.

The crawler reads :data:`DATA` rather than a URL: :rfc:`2341` fixes the bits and
requests no IANA registry for them. A value is the four-octet bit mask of the
``L2F_CLOSE_WHY`` sub-option of an ``L2F_CLOSE`` message (:rfc:`2341#section-4.4.5`),
whose bits in ``0xFF000000`` are each vendor's own.

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter
    from typing import Callable

__all__ = ['CloseReason']

#: Reason bits of :rfc:`2341#section-4.4.5`.
#:
#: Maps a bit to the enumeration name it takes and the comment rendered above
#: it.
DATA = {
    0x00000001: ('Authentication_failed', 'Authentication failed [:rfc:`2341`]'),
    0x00000002: ('Out_of_resources', 'Out of resources [:rfc:`2341`]'),
    0x00000004: ('Administrative_intervention', 'Administrative intervention [:rfc:`2341`]'),
    0x00000008: ('User_quota_exceeded', 'User quota exceeded [:rfc:`2341`]'),
    0x00000010: ('Protocol_error', 'Protocol error [:rfc:`2341`]'),
    0x00000020: ('Unknown_user', 'Unknown user [:rfc:`2341`]'),
    0x00000040: ('Incorrect_password', 'Incorrect password [:rfc:`2341`]'),
    0x00000080: ('PPP_configuration_incompatible', 'PPP configuration incompatible [:rfc:`2341`]'),
    0x00000100: ('Wrong_multilink_PPP_destination', 'Wrong multilink PPP destination [:rfc:`2341`]'),
}  # type: dict[int, tuple[str, str]]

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
from __future__ import annotations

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
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`).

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
    def _missing_(cls, value: int) -> {NAME}:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not ({FLAG}):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        return super()._missing_(value)
'''  # type: Callable[[str, str, str, str, str], str]


class CloseReason(Vendor):
    """L2F_CLOSE Reasons [:rfc:`2341`]"""

    #: Value limit checker, accepting any mask of the four octets, a composite
    #: or a vendor's bit among them.
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFFFFFFFF'

    def request(self) -> dict[int, tuple[str, str]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data
            (:data:`~pcapkit.vendor.l2f.close_reason.DATA`).

        """
        return DATA

    def count(self, data: dict[int, tuple[str, str]]) -> Counter[str]:  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(self.safe_name(name) for name, _ in data.values())

    def process(self, data: dict[int, tuple[str, str]]) -> list[str]:  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields.

        """
        enum = []  # type: list[str]
        for code, (name, desc) in data.items():
            renm = self.rename(name, str(code))
            enum.append(f'#: {self.wrap_comment(desc)}\n    {renm} = 0x{code:08X}')
        return enum

    def context(self, data: dict[int, tuple[str, str]]) -> str:  # type: ignore[override]
        """Generate constant context.

        Args:
            data: Registry data.

        Returns:
            Constant context.

        """
        enum = self.process(data)
        ENUM = '\n\n    '.join(map(lambda s: s.rstrip(), enum)).strip()
        return LINE(self.NAME, self.DOCS, self.FLAG, ENUM, self.__module__)


if __name__ == '__main__':
    CloseReason()
