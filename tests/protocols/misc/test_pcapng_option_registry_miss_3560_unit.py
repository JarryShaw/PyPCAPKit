# -*- coding: utf-8 -*-
"""GitHub issue #3560: parsing an unregistered PCAP-NG option leaves ``Option.registry`` as it was.

An option area reads each option's schema by bare index into its namespace's map
under :attr:`Option.registry <pcapkit.protocols.misc.pcapng.schema.Option.registry>`.
Without the fix those maps are plain :class:`collections.defaultdict` maps, so a code
nobody registered is inserted as
:class:`~pcapkit.protocols.misc.pcapng.schema.UnknownOption`, and a later
:meth:`Option.register <pcapkit.protocols.misc.pcapng.schema.Option.register>` warns
of an overwrite that never happened, the miss #425 rules out.

Each case parses a block of every block type holding an option area, carrying an
option of a code no namespace assigns. Every octet string is built here.
:mod:`pcapkit` is imported inside each test, after
:func:`~tests._support.reimport_once_per_class`.

"""
from __future__ import annotations

import contextlib
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.protocols.misc._pcapng import make_context

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): a :class:`collections.defaultdict` subclass's ``__missing__``, which
#: each interpreter implements.
__tier__ = 'ALL'

#: A TLS key log line, for a Decryption Secrets Block to hold.
KEY_LOG = b'CLIENT_RANDOM ' + b'00' * 32 + b' ' + b'11' * 48 + b'\n'

#: The block type of each block holding an option area, and its fields before the area,
#: by the namespace its options are read in. The Name Resolution Block's fields are the
#: end of its records.
BLOCKS = {
    'dsb': (10, struct.pack('<II', 0x544C534B, len(KEY_LOG)) + KEY_LOG),
    'epb': (6, struct.pack('<IIIII', 0, 0, 0, 4, 4) + b'abcd'),
    'if': (1, struct.pack('<HHI', 1, 0, 0x40000)),
    'isb': (5, struct.pack('<III', 0, 0, 0)),
    'ns': (4, bytes(4)),
    'opt': (0x0A0D0D0A, bytes.fromhex('4d3c2b1a 0100 0000') + b'\xff' * 8),
    'pack': (2, struct.pack('<HHIIII', 0, 0, 0, 0, 4, 4) + b'abcd'),
}


def holding(ns: str, code: int) -> bytes:
    """The little-endian block whose options are read in ``ns``, holding an option of ``code``."""
    type_, fields = BLOCKS[ns]
    body = fields + struct.pack('<HH', code, 4) + b'abcd' + bytes(4)
    return struct.pack('<II', type_, len(body) + 12) + body + struct.pack('<I', len(body) + 12)


def unassigned() -> int:
    """The lowest option code no namespace assigns, derived from the registry."""
    from pcapkit.const.pcapng.option_type import OptionType

    taken = {code for members in OptionType.__members_ns__.values() for code in members}
    return min(set(range(1, 0x10000)) - taken)


class PCAPNGOptionRegistryMissTests(unittest.TestCase):
    """An option of an unregistered code read from a block inserts nothing into its namespace."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @contextlib.contextmanager
    def kept(self) -> 'Iterator[dict[str, dict[Any, Any]]]':
        """Yield every namespace's entries, restored in place on exit."""
        from pcapkit.protocols.misc.pcapng.schema import Option

        saved = {key: dict(value) for key, value in Option.registry.items()}
        try:
            yield saved
        finally:
            for key in set(Option.registry) - set(saved):
                del Option.registry[key]
            for key, value in saved.items():
                Option.registry[key].clear()
                Option.registry[key].update(value)

    def parse(self, ns: str, code: int) -> 'Any':
        """The option read from the block :func:`holding` builds for ``ns`` and ``code``.

        The Packet Block is obsolete, which its parse warns of.

        """
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities.warnings import DeprecatedFormatWarning

        data = holding(ns, code)
        if ns == 'opt':
            return PCAPNG(data, len(data), num=0, sct=1, ctx=None).schema.block.options[0]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecatedFormatWarning)
            return PCAPNG(data, len(data), num=2, sct=1, ctx=make_context()).schema.block.options[0]

    def test_every_namespace_has_a_block(self) -> None:
        from pcapkit.protocols.misc.pcapng.schema import Option

        self.assertEqual(set(BLOCKS), set(Option.registry))

    def test_a_parse_leaves_every_registry_unchanged(self) -> None:
        from pcapkit.protocols.misc.pcapng.schema import Option, UnknownOption

        code = unassigned()
        for ns in BLOCKS:
            with self.subTest(ns=ns), self.kept() as before:
                option = self.parse(ns, code)
                self.assertIs(type(option), UnknownOption)
                self.assertEqual(option.type.opt_value, code)
                self.assertEqual({key: dict(value) for key, value in Option.registry.items()}, before)

    def test_a_later_registration_is_silent(self) -> None:
        from pcapkit.protocols.misc.pcapng.schema import Option
        from pcapkit.utilities.warnings import RegistryWarning

        class Probe(Option):
            """An option schema for the code read."""

        code = unassigned()
        for ns in BLOCKS:
            with self.subTest(ns=ns), self.kept():
                read = self.parse(ns, code).type
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    Option.register(read, Probe, ns=ns)
                self.assertEqual([str(item.message) for item in caught
                                  if issubclass(item.category, RegistryWarning)], [])
                self.assertIs(Option.registry[ns][read], Probe)

    def test_a_namespace_a_registration_creates_is_miss_safe(self) -> None:
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.protocols.misc.pcapng.schema import Option, UnknownOption

        with self.kept():
            Option.register(OptionType.opt_comment, Option.registry['opt'][OptionType.opt_comment], ns='w3560')
            registry = Option.registry['w3560']
            before = dict(registry)
            self.assertIs(registry[OptionType.get(unassigned(), namespace='w3560')], UnknownOption)
            self.assertEqual(dict(registry), before)


if __name__ == '__main__':
    unittest.main()
