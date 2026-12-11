from __future__ import annotations

import importlib.util
import unittest
from unittest import mock

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ProtocolRegistryRuntimeTests(unittest.TestCase):
    def _keep_registry(self, owner: type) -> None:
        """Put ``owner``'s own ``__proto__`` back after the test, even if it fails."""
        patcher = mock.patch.dict(owner.__dict__['__proto__'])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_link_register_rejects_non_protocol_types(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.link import Link
        from pcapkit.utilities.exceptions import RegistryError

        self._keep_registry(Link)
        with self.assertRaises(RegistryError):
            Link.register(EtherType.Internet_Protocol_version_4, dict)

    def test_link_register_warns_on_overwrite(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link import Ethernet
        from pcapkit.protocols.link.link import Link

        self._keep_registry(Link)
        with mock.patch('pcapkit.protocols.link.link.warn') as warn:
            Link.register(EtherType.Internet_Protocol_version_4, Ethernet)
        warn.assert_called_once()
        self.assertIs(Link.__dict__['__proto__'][EtherType.Internet_Protocol_version_4], Ethernet)

    def test_internet_register_rejects_non_protocol_types(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.utilities.exceptions import RegistryError

        self._keep_registry(Internet)
        with self.assertRaises(RegistryError):
            Internet.register(TransType.TCP, list)

    def test_internet_register_warns_on_overwrite(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet import IPv6
        from pcapkit.protocols.internet.internet import Internet

        self._keep_registry(Internet)
        with mock.patch('pcapkit.protocols.internet.internet.warn') as warn:
            Internet.register(TransType.TCP, IPv6)
        warn.assert_called_once()
        self.assertIs(Internet.__dict__['__proto__'][TransType.TCP], IPv6)

    def test_transport_register_rejects_abstract_base_usage(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.transport import Transport
        from pcapkit.utilities.exceptions import UnsupportedCall

        with self.assertRaises(UnsupportedCall):
            Transport.register(80, Raw)

    def test_transport_register_rejects_non_protocol_types(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        self._keep_registry(TCP)
        with self.assertRaises(TypeError):
            TCP.register(65535, dict)

    def test_transport_register_warns_on_overwrite(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP

        self._keep_registry(TCP)
        with mock.patch('pcapkit.protocols.transport.transport.warn') as warn:
            TCP.register(80, Raw)
        warn.assert_called_once()
        self.assertIs(TCP.__dict__['__proto__'][80], Raw)

    def test_pcap_frame_register_rejects_non_protocol_types(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.utilities.exceptions import RegistryError

        self._keep_registry(Frame)
        with self.assertRaises(RegistryError):
            Frame.register(LinkType.ETHERNET, dict)

    def test_pcap_frame_register_warns_on_overwrite(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.raw.protocol import Raw

        self._keep_registry(Frame)
        with mock.patch('pcapkit.protocols.misc.pcap.frame.protocol.warn') as warn:
            Frame.register(LinkType.ETHERNET, Raw)
        warn.assert_called_once()
        self.assertIs(Frame.__dict__['__proto__'][LinkType.ETHERNET], Raw)


if __name__ == '__main__':
    unittest.main()
