from __future__ import annotations

import importlib.util
from ipaddress import ip_address
import unittest

from tests._support import reimport_once_per_class

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TraceFlowDataModelTests(unittest.TestCase):
    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_tcp_traceflow_data_models_and_package_aliases(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.foundation.traceflow.data import TraceFlowData
        from pcapkit.foundation.traceflow.tcp import Data_Buffer, Data_Index, Data_Packet
        from pcapkit.foundation.traceflow.tcp.data import Buffer, Index, Packet

        src = ip_address('2001:db8::1')
        dst = ip_address('2001:db8::2')
        frame = {'frame': 1}
        packet = Packet(LinkType.ETHERNET, 1, frame, True, False, False, src, dst, 12345, 443,
                        1.5, 7, 8, b'tcp-header', bytearray(b'payload'))
        self.assertIsInstance(packet, Data_Packet)
        self.assertEqual(packet.src, src)
        self.assertEqual(packet.frame, frame)
        self.assertFalse(packet.rst)
        # the segment fields a tracer asked to analyse hands to the reassembler
        self.assertEqual((packet.seq, packet.ack), (7, 8))
        self.assertEqual(packet.payload, bytearray(b'payload'))

        dumper = object()
        origin = (src, 12345)
        buffer = Buffer(dumper, [1, 2], '2001_db8_1-12345_2001_db8_2-443',
                        origin, [1], [2], {origin}, False, {origin: 6}, None)
        self.assertIsInstance(buffer, Data_Buffer)
        self.assertEqual(buffer.fpout, dumper)
        self.assertEqual(buffer.origin, origin)
        self.assertEqual((buffer.forward, buffer.reverse), ([1], [2]))
        self.assertEqual(buffer.fin, {origin})
        self.assertFalse(buffer.reset)
        # each direction's base sequence number, keyed by its sender (#2962)
        self.assertEqual(buffer.base_seq, {origin: 6})
        self.assertIsNone(buffer.reassembly)

        index = Index('/tmp/flow.json', (1, 2), buffer.label, (1,), (2,), None)
        self.assertIsInstance(index, Data_Index)
        self.assertEqual(index.index, (1, 2))
        # each direction stays recoverable, so a caller can still ask which way a
        # given frame went without taking the label apart
        self.assertEqual((index.forward, index.reverse), ((1,), (2,)))
        # ``packet`` reads through __getattr__ even when there is nothing deferred
        self.assertIsNone(index.packet)
        self.assertIn('packet', index)
        self.assertIsNone(index.to_dict()['packet'])

        storage = TraceFlowData((index,))
        self.assertEqual(storage.tcp, (index,))


if __name__ == '__main__':
    unittest.main()
