# -*- coding: utf-8 -*-
"""``from_data`` and a data-model item refuse a key their builder never reads (#4079).

Such a key was dropped: ``TCP.from_data`` given a parse's ``to_dict()`` with a
misspelt ``srcprot`` built the parsed ``srcport``, and a TCP option given as the
family base ``tcp.data.Option`` holding ``bogus`` built as without it, where the
same keys as a keyword or in a ``(code, mapping)`` pair raise
:exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (#3572). The keys a parse
adds stay taken: every layer of every sample capture rebuilds from its
``to_dict()`` byte for byte, and none is refused for a key.

This module is runtime tier: it reads the generated captures.

"""
from __future__ import annotations

import importlib.util
import unittest
import warnings

from tests._support import close_extractor, sample_path
from tests._tiers import ROOT

#: Test tier (#1958): sweeps every sample capture.
__tier__ = 'ALL'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: The sample captures, as :file:`examples/captures/` holds them.
CAPTURES = tuple(sorted(path.name for path in (ROOT / 'examples' / 'captures').iterdir()
                        if path.suffix in ('.pcap', '.pcapng', '.cap')))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class UnreadKeyTests(unittest.TestCase):
    """A key no field or keyword names is refused; a parse's own keys rebuild."""

    def test_issue_reproduction(self) -> None:
        """The issue's two builds raise, as the same key in a mapping does."""
        from pcapkit.const.tcp.option import Option as Enum_Option
        from pcapkit.protocols.transport.tcp import TCP
        from pcapkit.protocols.transport.tcp.data import Option
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = TCP(TCP.from_fields(srcport=1, dstport=2).data).info.to_dict()
            self.assertEqual(bytes(TCP.from_data(parsed).data), bytes(TCP.from_fields(srcport=1, dstport=2).data))
            with self.assertRaisesRegex(UnexpectedKeyword, r"^TCP: unexpected key\(s\) of data: 'srcprot'"):
                TCP.from_data({**parsed, 'srcprot': 5})

            mss = Enum_Option.Maximum_Segment_Size
            fields = {'kind': mss, 'length': 4, 'mss': 1460}
            self.assertEqual(TCP.from_fields(options=[(mss, Option.from_dict(fields))]).data[20:].hex(), '020405b4')
            for given in (Option.from_dict({**fields, 'bogus': 1}), {**fields, 'bogus': 1}):
                with self.subTest(given=type(given).__name__), \
                        self.assertRaisesRegex(UnexpectedKeyword, r"^TCP: \[OptNo 2\] unexpected keyword\(s\): 'bogus'"):
                    TCP.from_fields(options=[(mss, given)])

    def test_subclass_parse_keys(self) -> None:
        """A subclass declaring no models keeps its base's, and takes a key its ``__parse_keys__`` declares."""
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.protocols.transport.tcp import TCP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        class Tagged4079(TCP):
            """A protocol outside pcapkit whose parse adds a key."""

            __parse_keys__ = ('tag_4079',)

        # NOTE: A concrete subclass is named in the registry, which this test leaves as it found it.
        self.addCleanup(ProtocolBase.__registry__.pop, 'TAGGED4079', None)
        self.assertIs(Tagged4079.__data__, TCP.__data__)
        self.assertIs(Tagged4079.__schema__, TCP.__schema__)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            built = TCP.from_fields(srcport=1, dstport=2)
            info = Tagged4079(built.data).info
            self.assertEqual(info.to_dict(), TCP(built.data).info.to_dict())
            parsed = {**info.to_dict(), 'tag_4079': 1}
            self.assertIn('packet', parsed)
            with self.assertRaisesRegex(UnexpectedKeyword, r"^TCP: unexpected key\(s\) of data: 'tag_4079'"):
                TCP.from_data(parsed)
            self.assertEqual(bytes(Tagged4079.from_data(parsed).data), bytes(built.data))

    def test_parse_added_keys(self) -> None:
        """A key a parse adds outside the samples, as RADIUS's ``eap`` or a BGP-4 OPEN's ``remainder``, is taken."""
        from pcapkit.protocols.application.bgpv4 import BGPv4
        from pcapkit.protocols.application.radius import RADIUS

        eap = bytes.fromhex('0101000501')
        cases = (
            (RADIUS, bytes((1, 1, 0, 22 + len(eap))) + bytes(16) + bytes((79, 2 + len(eap))) + eap,
             lambda info: info.eap),
            (BGPv4, b'\xff' * 16 + bytes.fromhex('001f0104000100b40102030400abcd'),
             lambda info: info.message.remainder),
            (BGPv4, b'\xff' * 16 + bytes.fromhex('001a0200000000090aff'),
             lambda info: info.message.nlri[0].trailing),
        )
        for cls, octets, held in cases:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                info = cls(octets).info
                held(info)
                for given in (info, info.to_dict()):
                    with self.subTest(octets=octets.hex(), given=type(given).__name__):
                        self.assertEqual(bytes(cls.from_data(given).data), octets)

    def test_parse_keys_rebuild(self) -> None:
        """Every layer of every sample capture rebuilds from its ``to_dict()``, refused for no key."""
        from pcapkit.interface import extract
        from pcapkit.protocols.misc.pcap.frame import Frame
        from pcapkit.protocols.misc.pcapng import PCAPNG
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        self.assertTrue(CAPTURES)
        for name in CAPTURES:
            with self.subTest(capture=name), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                extractor = extract(fin=sample_path(name), store=True)
                self.addCleanup(close_extractor, extractor)
                for number, layer in enumerate(extractor.frame, 1):
                    while layer is not None and type(layer).__name__ != 'NoPayload':
                        kwargs = {}  # type: dict[str, object]
                        if isinstance(layer, Frame):
                            kwargs = {'num': layer.info.number, 'header': layer.header}
                        elif isinstance(layer, PCAPNG):
                            # NOTE: A block reads in its own section, as test.pcapng's second holds fewer interfaces.
                            kwargs = {'num': number, 'sct': layer._sect, 'ctx': layer._ctx}
                        # NOTE: No layer of the samples is expected to fail, each block in its own section, so
                        # every one is compared byte for byte.
                        try:
                            rebuilt = type(layer).from_data(layer.info.to_dict(), **kwargs)
                        except UnexpectedKeyword as exc:
                            self.fail(f'{name} #{number} {type(layer).__name__}: {exc}')
                        self.assertEqual(bytes(rebuilt.data), bytes(layer.data),
                                         f'{name} #{number} {type(layer).__name__}')
                        nxt = getattr(layer, '_next', None)
                        layer = nxt if nxt is not layer else None


if __name__ == '__main__':
    unittest.main()
