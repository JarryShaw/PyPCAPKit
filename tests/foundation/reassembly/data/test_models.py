from __future__ import annotations

import importlib.util
from ipaddress import ip_address
import unittest

from tests._support import reimport_once_per_class

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ReassemblyDataModelTests(unittest.TestCase):
    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_ip_data_models_and_package_aliases(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.reassembly.data import Completion, ReassemblyData
        from pcapkit.foundation.reassembly.ip import (Data_Buffer, Data_Datagram, Data_DatagramID,
                                                      Data_Packet)
        from pcapkit.foundation.reassembly.ip.data import Buffer, Datagram, DatagramID, Packet

        src = ip_address('192.0.2.1')
        dst = ip_address('198.51.100.2')
        bufid = (src, dst, 123, TransType.UDP)

        packet = Packet(bufid, 7, 8, 20, True, 28, b'ip-header', bytearray(b'payload'), 1000.0)
        self.assertIsInstance(packet, Data_Packet)
        self.assertEqual(packet.bufid, bufid)
        self.assertEqual(packet.payload, bytearray(b'payload'))
        self.assertEqual(packet.timestamp, 1000.0)

        datagram_id = DatagramID(src, dst, 123, TransType.UDP)
        datagram = Datagram(Completion.PARTIAL, datagram_id, (7,), b'ip-header', (b'payload',), None, ())
        self.assertIsInstance(datagram.id, Data_DatagramID)
        self.assertIsInstance(datagram, Data_Datagram)
        self.assertFalse(datagram.completed)
        self.assertIs(datagram.completed, Completion.PARTIAL)
        self.assertEqual(datagram.to_dict()['payload'], (b'payload',))
        self.assertEqual(datagram.conflict, ())

        buffer = Buffer(-1, bytearray(b'\x01'), [7], b'ip-header', bytearray(b'payload'), 1000.0, [],
                        [(8, 15, True)], [(8, 7, b'payload')])
        self.assertIsInstance(buffer, Data_Buffer)
        self.assertEqual(buffer.index, [7])
        self.assertEqual(buffer.timestamp, 1000.0)
        self.assertEqual(buffer.conflict, [])
        self.assertEqual(buffer.extent, [(8, 15, True)])
        self.assertEqual(buffer.fragment, [(8, 7, b'payload')])

        storage = ReassemblyData((datagram,), (), (), ())
        self.assertEqual(storage.ipv4, (datagram,))
        self.assertEqual(storage.ipv6, ())
        self.assertEqual(storage.tcp, ())
        self.assertEqual(storage.dtls, ())

    def test_completion_is_a_string_that_reads_as_a_bool(self) -> None:
        """The contract ``Datagram.completed`` has to keep as a StrEnum.

        Deriving from :class:`~pcapkit.utilities.compat.StrEnum` -- as
        :class:`~pcapkit.protocols.application.httpv1.protocol.Type` does -- buys
        serialisability and comparison against a plain string. What it must not
        cost is the truthiness callers rely on, as for a :obj:`bool` field,
        which needs ``__bool__`` overridden because every non-empty string is
        otherwise truthy.

        """
        import json

        from pcapkit.foundation.reassembly.data import Completion

        # only COMPLETE is truthy, so ``if datagram.completed:`` reads as a bool would
        self.assertTrue(Completion.COMPLETE)
        self.assertFalse(Completion.PARTIAL)
        self.assertFalse(Completion.TIMEOUT)
        self.assertFalse(Completion.OVERLAP)

        # ... while equality against a bool stays broken, as documented
        self.assertNotEqual(Completion.COMPLETE, True)
        self.assertNotEqual(Completion.PARTIAL, False)

        # what the str base adds
        self.assertIsInstance(Completion.TIMEOUT, str)
        self.assertEqual(Completion.TIMEOUT, 'timeout')
        self.assertEqual(str(Completion.PARTIAL), 'partial')
        self.assertEqual(json.dumps(Completion.PARTIAL), '"partial"')

        # and identity still works, which is what the assertions elsewhere use
        self.assertIs(Completion('complete'), Completion.COMPLETE)

    def test_completion_values_are_pinned(self) -> None:
        """GitHub issue #884: pin every member's exact value and the member set.

        :class:`~pcapkit.foundation.reassembly.data.Completion` spells its
        values with ``auto()``, which on a
        :class:`~pcapkit.utilities.compat.StrEnum` returns ``name.lower()``, so
        a change to ``_generate_next_value_`` could silently alter these
        wire-visible strings without this test noticing unless every member
        and every value is asserted explicitly.

        """
        from pcapkit.foundation.reassembly.data import Completion

        self.assertEqual([member.name for member in Completion],
                        ['COMPLETE', 'PARTIAL', 'TIMEOUT', 'OVERLAP'])

        self.assertEqual(Completion.COMPLETE, 'complete')
        self.assertEqual(Completion.PARTIAL, 'partial')
        self.assertEqual(Completion.TIMEOUT, 'timeout')
        self.assertEqual(Completion.OVERLAP, 'overlap')

    def test_tcp_data_models_and_package_aliases(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.tcp import (Data_Buffer, Data_Datagram, Data_DatagramID,
                                                       Data_Fragment, Data_HoleDescriptor, Data_Packet)
        from pcapkit.foundation.reassembly.tcp.data import (Buffer, Datagram, DatagramID,
                                                            Fragment, HoleDescriptor, Packet)

        src = ip_address('192.0.2.10')
        dst = ip_address('198.51.100.20')
        bufid = (src, 12345, dst, 443)

        packet = Packet(bufid, 100, 200, 3, True, False, False, 5, 0, 4,
                        b'tcp-header', bytearray(b'hello'), 1000.0)
        self.assertIsInstance(packet, Data_Packet)
        self.assertEqual(packet.first, 0)
        self.assertTrue(packet.syn)
        self.assertEqual(packet.timestamp, 1000.0)

        datagram_id = DatagramID((src, 12345), (dst, 443), 200)
        datagram = Datagram(Completion.COMPLETE, datagram_id, (3,), b'tcp-header', b'hello',
                            {'parsed': True}, ())
        self.assertIsInstance(datagram.id, Data_DatagramID)
        self.assertIsInstance(datagram, Data_Datagram)
        self.assertTrue(datagram.completed)
        self.assertIs(datagram.completed, Completion.COMPLETE)
        self.assertEqual(datagram.conflict, ())

        hole = HoleDescriptor(5, 10)
        fragment = Fragment([3], 100, 5, bytearray(b'hello'), [], [])
        buffer = Buffer([hole], b'tcp-header', {200: fragment}, 1000.0)
        self.assertIsInstance(hole, Data_HoleDescriptor)
        self.assertIsInstance(fragment, Data_Fragment)
        self.assertIsInstance(buffer, Data_Buffer)
        self.assertEqual(buffer.ack[200].raw, bytearray(b'hello'))
        self.assertEqual(buffer.timestamp, 1000.0)


if __name__ == '__main__':
    unittest.main()
