# -*- coding: utf-8 -*-
"""IMAP Command
==================

.. module:: pcapkit.vendor.imap.command

This module contains the vendor crawler for **IMAP Command**,
which is automatically generating :class:`pcapkit.const.imap.command.Command`.

No registry lists the IMAP commands: :rfc:`3501#section-6` and
:rfc:`9051#section-6` define them, and IANA's IMAP Capabilities registry names
the extensions that add others without listing their commands. So the crawler
reads a ``DATA`` literal transcribed from those RFCs, as
:mod:`pcapkit.vendor.pop3.command` does (:ref:`const-vendor-pairing`). A
command no RFC there defines resolves to an unregistered member.

"""

import collections
import sys
from typing import TYPE_CHECKING

from pcapkit.vendor.default import Vendor

if TYPE_CHECKING:
    from collections import Counter
    from typing import Callable

__all__ = ['Command']

#: Each command name mapped to its arguments as the ``command`` grammar of
#: :rfc:`9051#section-9` names them, or of :rfc:`3501#section-9` for a command
#: :rfc:`9051` removed, and the sections that define it, in the order of
#: :rfc:`9051#section-6`.
DATA = {
    'CAPABILITY': ('CAPABILITY', (':rfc:`3501#section-6.1.1`', ':rfc:`9051#section-6.1.1`')),
    'NOOP': ('NOOP', (':rfc:`3501#section-6.1.2`', ':rfc:`9051#section-6.1.2`')),
    'LOGOUT': ('LOGOUT', (':rfc:`3501#section-6.1.3`', ':rfc:`9051#section-6.1.3`')),
    'STARTTLS': ('STARTTLS', (':rfc:`3501#section-6.2.1`', ':rfc:`9051#section-6.2.1`')),
    'AUTHENTICATE': ('AUTHENTICATE auth-type [initial-resp]',
                     (':rfc:`3501#section-6.2.2`', ':rfc:`9051#section-6.2.2`')),
    'LOGIN': ('LOGIN userid password', (':rfc:`3501#section-6.2.3`', ':rfc:`9051#section-6.2.3`')),
    'ENABLE': ('ENABLE capability [capability ...]', (':rfc:`9051#section-6.3.1`',)),
    'SELECT': ('SELECT mailbox', (':rfc:`3501#section-6.3.1`', ':rfc:`9051#section-6.3.2`')),
    'EXAMINE': ('EXAMINE mailbox', (':rfc:`3501#section-6.3.2`', ':rfc:`9051#section-6.3.3`')),
    'CREATE': ('CREATE mailbox', (':rfc:`3501#section-6.3.3`', ':rfc:`9051#section-6.3.4`')),
    'DELETE': ('DELETE mailbox', (':rfc:`3501#section-6.3.4`', ':rfc:`9051#section-6.3.5`')),
    'RENAME': ('RENAME mailbox mailbox', (':rfc:`3501#section-6.3.5`', ':rfc:`9051#section-6.3.6`')),
    'SUBSCRIBE': ('SUBSCRIBE mailbox', (':rfc:`3501#section-6.3.6`', ':rfc:`9051#section-6.3.7`')),
    'UNSUBSCRIBE': ('UNSUBSCRIBE mailbox', (':rfc:`3501#section-6.3.7`', ':rfc:`9051#section-6.3.8`')),
    'LIST': ('LIST [list-select-opts] mailbox mbox-or-pat [list-return-opts]',
             (':rfc:`3501#section-6.3.8`', ':rfc:`9051#section-6.3.9`')),
    'LSUB': ('LSUB mailbox list-mailbox', (':rfc:`3501#section-6.3.9`',)),
    'NAMESPACE': ('NAMESPACE', (':rfc:`9051#section-6.3.10`',)),
    'STATUS': ('STATUS mailbox (status-att [status-att ...])',
               (':rfc:`3501#section-6.3.10`', ':rfc:`9051#section-6.3.11`')),
    'APPEND': ('APPEND mailbox [flag-list] [date-time] literal',
               (':rfc:`3501#section-6.3.11`', ':rfc:`9051#section-6.3.12`')),
    'IDLE': ('IDLE', (':rfc:`9051#section-6.3.13`',)),
    'CHECK': ('CHECK', (':rfc:`3501#section-6.4.1`',)),
    'CLOSE': ('CLOSE', (':rfc:`3501#section-6.4.2`', ':rfc:`9051#section-6.4.1`')),
    'UNSELECT': ('UNSELECT', (':rfc:`9051#section-6.4.2`',)),
    'EXPUNGE': ('EXPUNGE', (':rfc:`3501#section-6.4.3`', ':rfc:`9051#section-6.4.3`')),
    'SEARCH': ('SEARCH [search-return-opts] search-program',
               (':rfc:`3501#section-6.4.4`', ':rfc:`9051#section-6.4.4`')),
    'FETCH': ('FETCH sequence-set (ALL / FULL / FAST / fetch-att / (fetch-att [fetch-att ...]))',
              (':rfc:`3501#section-6.4.5`', ':rfc:`9051#section-6.4.5`')),
    'STORE': ('STORE sequence-set store-att-flags', (':rfc:`3501#section-6.4.6`', ':rfc:`9051#section-6.4.6`')),
    'COPY': ('COPY sequence-set mailbox', (':rfc:`3501#section-6.4.7`', ':rfc:`9051#section-6.4.7`')),
    'MOVE': ('MOVE sequence-set mailbox', (':rfc:`9051#section-6.4.8`',)),
    'UID': ('UID (copy / move / fetch / search / store / uid-expunge)',
            (':rfc:`3501#section-6.4.8`', ':rfc:`9051#section-6.4.9`')),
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
    def get(cls, key: 'Any', default: 'Any' = NO_DEFAULT) -> '{NAME}':
        """Resolve ``key`` to a member, folding a :class:`str` to upper case.

        Command names are not case-sensitive (:rfc:`9051#section-9`), and each
        member is named, and valued, its command in upper case.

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
    def _validate_value(cls, value: 'Any') -> 'None':
        """Reject ``value`` unless it is a :class:`str`, as :meth:`_missing_` does.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` is not a :class:`str`.

        """
        if not isinstance(value, str):
            raise EnumValueError(f'{{value!r}} is not a valid {{cls.__name__}}')

    @classmethod
    def _missing_(cls, value: 'str') -> '{NAME}':
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item, matched case-insensitively against the
                member names (:rfc:`9051#section-9`). A command no member names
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
    """IMAP Command"""

    def request(self) -> 'dict[str, tuple[str, tuple[str, ...]]]':  # type: ignore[override] # pylint: disable=arguments-differ
        """Fetch registry data.

        Returns:
            Registry data (:data:`~pcapkit.vendor.imap.command.DATA`).

        """
        return DATA

    def count(self, data: 'dict[str, tuple[str, tuple[str, ...]]]') -> 'Counter[str]':  # type: ignore[override]
        """Count field records.

        Args:
            data: Registry data.

        Returns:
            Field recordings.

        """
        return collections.Counter(data)

    def process(self, data: 'dict[str, tuple[str, tuple[str, ...]]]') -> 'list[str]':  # type: ignore[override]
        """Process registry data.

        Args:
            data: Registry data.

        Returns:
            Enumeration fields.

        """
        enum = []  # type: list[str]
        for keyword, (synopsis, cites) in data.items():
            refs = ''.join(f'[{cite}]' for cite in cites)
            desc = self.wrap_comment(f'{synopsis} {refs}')
            enum.append(f'#: {desc}\n    {keyword} = {keyword!r}')
        return enum

    def context(self, data: 'dict[str, tuple[str, tuple[str, ...]]]') -> 'str':  # type: ignore[override]
        """Generate constant context.

        Args:
            data: Registry data.

        Returns:
            Constant context.

        """
        ENUM = '\n\n    '.join(self.process(data))
        return LINE(self.NAME, self.DOCS, ENUM, self.__module__)


if __name__ == '__main__':
    sys.exit(Command())  # type: ignore[arg-type]
