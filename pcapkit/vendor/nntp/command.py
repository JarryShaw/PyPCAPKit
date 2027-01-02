# -*- coding: utf-8 -*-
"""NNTP Command
==================

.. module:: pcapkit.vendor.nntp.command

This module contains the vendor crawler for **NNTP Command**,
which is automatically generating :class:`pcapkit.const.nntp.command.Command`.

No registry lists the NNTP commands: :rfc:`3977#appendix-B` sums up the base
ones, and IANA's NNTP Capability Labels registry names the extensions adding
the others without listing them. So the crawler reads a ``DATA`` literal
transcribed from those RFCs, as :mod:`pcapkit.vendor.linux.arphrd` does
(:ref:`const-vendor-pairing`). A variant of ``LIST`` or ``MODE`` is the variant
keyword after it (:rfc:`3977#section-3.1`), so it is no member of its own. A
keyword no RFC there defines, such as the ``X``-commands of the Informational
:rfc:`2980`, resolves to an unregistered member.

"""
from __future__ import annotations

import collections
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter
    from typing import Callable

__all__ = ['Command']

#: Each command keyword mapped to its syntax, alternatives separated by ``/`` as
#: in ABNF, and the sections defining it: the commands of :rfc:`3977#appendix-B`,
#: then those of AUTHINFO (:rfc:`4643`), STARTTLS (:rfc:`4642`), STREAMING
#: (:rfc:`4644`) and COMPRESS (:rfc:`8054`).
DATA = {
    'ARTICLE': ('ARTICLE [message-id / number]', (':rfc:`3977#section-6.2.1`',)),
    'BODY': ('BODY [message-id / number]', (':rfc:`3977#section-6.2.3`',)),
    'CAPABILITIES': ('CAPABILITIES [keyword]', (':rfc:`3977#section-5.2`',)),
    'DATE': ('DATE', (':rfc:`3977#section-7.1`',)),
    'GROUP': ('GROUP group', (':rfc:`3977#section-6.1.1`',)),
    'HDR': ('HDR field [message-id / range]', (':rfc:`3977#section-8.5`',)),
    'HEAD': ('HEAD [message-id / number]', (':rfc:`3977#section-6.2.2`',)),
    'HELP': ('HELP', (':rfc:`3977#section-7.2`',)),
    'IHAVE': ('IHAVE message-id', (':rfc:`3977#section-6.3.2`',)),
    'LAST': ('LAST', (':rfc:`3977#section-6.1.3`',)),
    'LIST': ('LIST [keyword [wildmat / argument]]', (':rfc:`3977#section-7.6.1`', ':rfc:`6048#section-2`')),
    'LISTGROUP': ('LISTGROUP [group [range]]', (':rfc:`3977#section-6.1.2`',)),
    'MODE': ('MODE READER / STREAM', (':rfc:`3977#section-5.3`', ':rfc:`4644#section-2.3`')),
    'NEWGROUPS': ('NEWGROUPS date time [GMT]', (':rfc:`3977#section-7.3`',)),
    'NEWNEWS': ('NEWNEWS wildmat date time [GMT]', (':rfc:`3977#section-7.4`',)),
    'NEXT': ('NEXT', (':rfc:`3977#section-6.1.4`',)),
    'OVER': ('OVER [message-id / range]', (':rfc:`3977#section-8.3`',)),
    'POST': ('POST', (':rfc:`3977#section-6.3.1`',)),
    'QUIT': ('QUIT', (':rfc:`3977#section-5.4`',)),
    'STAT': ('STAT [message-id / number]', (':rfc:`3977#section-6.2.4`',)),
    'AUTHINFO': ('AUTHINFO USER username / PASS password / SASL mechanism [initial-response]',
                 (':rfc:`4643#section-2.3`', ':rfc:`4643#section-2.4`')),
    'STARTTLS': ('STARTTLS', (':rfc:`4642#section-2.2`', ':rfc:`8143#section-2`')),
    'CHECK': ('CHECK message-id', (':rfc:`4644#section-2.4`',)),
    'TAKETHIS': ('TAKETHIS message-id', (':rfc:`4644#section-2.5`',)),
    'COMPRESS': ('COMPRESS algorithm', (':rfc:`8054#section-2.2`',)),
}  # type: dict[str, tuple[str, tuple[str, ...]]]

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
from pcapkit.corekit.sentinels import NO_DEFAULT
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['{NAME}']


class {NAME}(EnumRegistry, StrEnum):
    """[{NAME}] {DOCS}"""

    {ENUM}

    @classmethod
    def get(cls, key: Any, default: Any = NO_DEFAULT) -> {NAME}:
        """Resolve ``key`` to a member, folding a :class:`str` to upper case.

        Command keywords are not case-sensitive (:rfc:`3977#section-3.1`), and
        each member is named, and valued, its keyword in upper case.

        Args:
            key: Key to get enum item.
            default: An already-registered value to fall back to, as
                :meth:`~pcapkit.corekit.enum.EnumLookup.get` takes it.

        Returns:
            The member ``key`` names or carries.

        Raises:
            EnumKeyError: If ``key`` names no member and there is no usable
                ``default``.
            EnumValueError: If ``key`` is not a :class:`str` and there is no
                usable ``default``.

        """
        if isinstance(key, str):
            return super().get(key.upper(), default)
        return super().get(key, default)

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it is a :class:`str`, as :meth:`_missing_` does.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not a :class:`str`.

        """
        if not isinstance(value, str):
            raise EnumValueError(f'{{value!r}} is not a valid {{cls.__name__}}')

    @classmethod
    def _missing_(cls, value: str) -> {NAME}:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item, matched case-insensitively against the
                member names (:rfc:`3977#section-3.1`). A keyword no member names
                resolves to an unregistered member named after it in upper case
                and valued as given (:issue:`860`).

        """
        if not isinstance(value, str):
            raise ValueError(f'{{value!r}} is not a valid {{cls.__name__}}')
        name = value.upper()
        if name in cls._member_map_:  # pylint: disable=no-member
            return cls._member_map_[name]  # pylint: disable=no-member
        return cls._unregistered_member(value, name)
'''.strip()  # type: Callable[[str, str, str, str], str]


class Command(Vendor):
    """NNTP Command"""

    def request(self) -> dict[str, tuple[str, tuple[str, ...]]]:  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data (:data:`~pcapkit.vendor.nntp.command.DATA`).

        """
        return DATA

    def count(self, data: dict[str, tuple[str, tuple[str, ...]]]) -> Counter[str]:  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(data)

    def process(self, data: dict[str, tuple[str, tuple[str, ...]]]) -> list[str]:  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields.

        """
        enum = []  # type: list[str]
        for keyword, (synopsis, cites) in data.items():
            refs = ''.join(f'[{cite}]' for cite in cites)
            enum.append(f'#: {self.wrap_comment(f"{synopsis} {refs}")}\n    {keyword} = {keyword!r}')
        return enum

    def context(self, data: dict[str, tuple[str, tuple[str, ...]]]) -> str:  # type: ignore[override]
        """Generate constant context.

        Args:
            data: Registry data.

        Returns:
            Constant context.

        """
        ENUM = '\n\n    '.join(self.process(data))
        return LINE(self.NAME, self.DOCS, ENUM, self.__module__)


if __name__ == '__main__':
    Command()
