# -*- coding: utf-8 -*-
"""GitHub issue #3890: a PCAP-NG block the data ends inside, parsed on its own, keeps what the cut leaves.

``OptionAreaField`` declares ``on_cut`` as ``'refuse'``, so an option area the data ends inside is
kept as the octets captured rather than its options read with zeros; and ``_cut_last_line`` reads
the record through ``cut_at``, so a key log line the data ends inside is the short read's, not a
malformed line. A block the data ends inside holds no trailing Block Total Length, so it keeps every
octet of its area captured, and warns only that it runs past the data (#3955). Every case builds its
own octets.

"""

import struct
import unittest
import warnings

from tests.protocols.misc._pcapng import make_context
from tests.protocols.misc.test_pcapng_option_area_kept_unit import _block, _epb, _idb
from tests.protocols.misc.test_pcapng_tls_keylog_malformed_1985_unit import TLS_LINE

#: An ``opt_comment`` of 8 octets, then ``opt_endofopt``.
OPTIONS = struct.pack('<HH', 1, 8) + b'comments' + bytes(4)
#: Where ``opt_comment`` ends: a cut there leaves whole options, read up to ``opt_endofopt``.
BOUNDARY = 12
#: A Decryption Secrets Block holding one TLS key log line, padded to 32 bits.
DSB = _block(10, struct.pack('<II', 0x544C534B, len(TLS_LINE)) + TLS_LINE + bytes(-len(TLS_LINE) % 4))


def parse(octets: bytes) -> 'tuple[object, list[str]]':
    """``octets`` parsed on their own as a block of a one-section context, and what it warned."""
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        block = PCAPNG(octets, len(octets), num=2, sct=1, ctx=make_context())
    return block.info, [str(item.message) for item in caught]


class PCAPNGBlockCutOnItsOwnTests(unittest.TestCase):

    def test_an_option_area_the_data_ends_inside_is_kept_as_captured(self) -> None:
        whole = _epb(OPTIONS)
        start = len(whole) - 4 - len(OPTIONS)
        self.assertEqual(len(parse(whole)[0].options), 2)
        for cut in sorted(set(range(start + 1, start + len(OPTIONS))) - {start + BOUNDARY}):
            with self.subTest(cut=cut):
                info, _ = parse(whole[:cut])
                self.assertEqual(len(info.options), 0)

    def test_a_block_the_data_ends_inside_reads_no_trailing_length(self) -> None:
        for name, build in (('epb', _epb), ('idb', _idb)):
            whole = build(OPTIONS)
            start = len(whole) - 4 - len(OPTIONS)
            self.assertEqual(parse(whole)[1], [])
            for cut in range(start + 1, len(whole)):
                with self.subTest(block=name, cut=cut):
                    info, messages = parse(whole[:cut])
                    self.assertEqual(len(messages), 1, messages)
                    self.assertIn(f'block length {len(whole)} exceeds the {cut} octet(s) left', messages[0])
                    if cut < start + len(OPTIONS) and cut != start + BOUNDARY:
                        self.assertEqual(info.options_raw, whole[start:cut])
                    else:
                        self.assertEqual(len(info.options), 2)

    def test_a_key_log_line_the_data_ends_inside_is_no_malformed_line(self) -> None:
        start = 16
        self.assertFalse([message for message in parse(DSB)[1] if 'key log line' in message])
        for cut in range(start + 1, start + len(TLS_LINE) - 1):
            with self.subTest(cut=cut):
                _, messages = parse(DSB[:cut])
                self.assertFalse([message for message in messages if 'key log line' in message], messages)


if __name__ == '__main__':
    unittest.main()
