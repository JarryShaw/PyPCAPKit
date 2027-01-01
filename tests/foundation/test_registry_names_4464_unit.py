# -*- coding: utf-8 -*-
"""GitHub issue #4464: reassembly and flow tracing names are ``StrEnum`` members.

#4456 made dump formats, layers and protocol names members of
:class:`~pcapkit.corekit.registry.RegistryName` enumerations, per the owner's Q10 on
#4368; this extends it to the reassembly and flow tracing registries. These checks pin:

* :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` and
  :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName`: every shipped name is
  a member keying :attr:`Extractor.__reassembly__
  <pcapkit.foundation.extraction.Extractor.__reassembly__>` or
  :attr:`Extractor.__traceflow__ <pcapkit.foundation.extraction.Extractor.__traceflow__>`
  and each engine's adapter map, and a :class:`str` is read as its member in any case;
* that registering under a new name, on the extractor or on an engine, adds a member;
* that the options, the extractor and the interface read a :class:`str` as the member,
  and keep a name no member names as the lower-cased :class:`str`.

"""
from __future__ import annotations

import enum
import os
import pickle
import subprocess  # nosec B404
import sys
import unittest
import warnings

from tests._support import close_extractor

#: Test tier (#1958): enumeration members and registrations, the same on every interpreter.
__tier__ = 'LATEST'

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SAMPLE = os.path.join(ROOT, 'examples', 'captures', 'in.pcap')

ENGINES = (
    'pcapkit.foundation.engines.pcap.PCAP', 'pcapkit.foundation.engines.pcapng.PCAPNG',
    'pcapkit.foundation.engines.dpkt.DPKT', 'pcapkit.foundation.engines.scapy.Scapy',
    'pcapkit.foundation.engines.pypcapfile.PyPCAPFile', 'pcapkit.foundation.engines.pyshark.PyShark',
)


def _engine(path: 'str') -> 'type':
    module, _, name = path.rpartition('.')
    return getattr(__import__(module, fromlist=[name]), name)


class _Names:
    """Shared checks, over one enumeration and the registry it keys."""

    table = ''
    members = {}  # type: dict[str, str]

    def names(self) -> 'type':
        raise NotImplementedError

    def test_members_key_the_registry(self) -> 'None':
        from pcapkit.corekit.registry import RegistryName
        from pcapkit.foundation.extraction import Extractor

        names = self.names()
        self.assertTrue(issubclass(names, RegistryName))
        self.assertTrue(issubclass(names, enum.StrEnum))
        self.assertEqual({member.name: member.value for member in names if member.value in self.members.values()},
                         self.members)
        registry = getattr(Extractor, self.table)
        for key in registry:
            self.assertIs(type(key), names, key)
        shipped = getattr(Extractor, '_shipped_' + self.table.strip('_'))
        for key in shipped:
            self.assertIs(type(key), names, key)

    def test_engine_adapter_maps_are_keyed_by_members(self) -> 'None':
        names = self.names()
        for path in ENGINES:
            for key in getattr(_engine(path), self.table):
                self.assertIs(type(key), names, (path, key))

    def test_a_str_is_read_in_any_case(self) -> 'None':
        names = self.names()
        for (name, value) in self.members.items():
            member = getattr(names, name)
            self.assertIs(names(value.upper()), member)
            self.assertIs(names.lookup(value.title()), member)
            self.assertEqual(member, value)
            self.assertEqual(str(member), value)
            self.assertEqual(repr(member), repr(value))
            self.assertEqual(f'{member}', value)
        missing = names.lookup('no-such-name')
        self.assertIs(type(missing), str)

    def test_a_member_pickles_by_name(self) -> 'None':
        names = self.names()
        for member in names:
            self.assertIs(pickle.loads(pickle.dumps(member)), member)


class TestReassemblyName(_Names, unittest.TestCase):
    """Reassembler names."""

    table = '__reassembly__'
    members = {'IPV4': 'ipv4', 'IPV6': 'ipv6', 'TCP': 'tcp', 'DTLS': 'dtls', 'SCTP': 'sctp',
               'TLS': 'tls', 'UDP': 'udp'}

    def names(self) -> 'type':
        from pcapkit.foundation.reassembly.reassembly import ReassemblyName
        return ReassemblyName

    def test_registering_a_new_name_adds_a_member(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.reassembly.reassembly import Reassembly, ReassemblyName

        class Mixin(Reassembly):  # pylint: disable=abstract-method
            def reassembly(self, info: 'object') -> 'None':
                pass

            def submit(self, buf: 'object', **kwargs: 'object') -> 'list[object]':
                return []

        self.addCleanup(Extractor.__reassembly__.pop, 'mixin_4464', None)
        self.assertIs(type(ReassemblyName.lookup('mixin_4464')), str)
        Extractor.register_reassembly('Mixin_4464', Mixin)
        member = ReassemblyName.lookup('MIXIN_4464')
        self.assertIs(type(member), ReassemblyName)
        self.assertEqual((member.name, member.value), ('MIXIN_4464', 'mixin_4464'))
        keys = [key for key in Extractor.__reassembly__ if key == 'mixin_4464']
        self.assertEqual(len(keys), 1)
        self.assertIs(keys[0], member)
        self.assertIs(type(Extractor.make_reassembly(member)), Mixin)
        self.assertIs(type(Extractor.make_reassembly('MIXIN_4464')), Mixin)

    def test_restoring_a_shipped_entry_keeps_its_member(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.reassembly.reassembly import ReassemblyName

        shipped = Extractor._shipped_reassembly[ReassemblyName.IPV4]
        incumbent = Extractor.__reassembly__.pop('ipv4')
        self.addCleanup(Extractor.__reassembly__.__setitem__, ReassemblyName.IPV4, incumbent)
        Extractor.register_reassembly('IPv4', shipped)
        (key,) = [key for key in Extractor.__reassembly__ if key == 'ipv4']
        self.assertIs(key, ReassemblyName.IPV4)

    def test_an_engine_adapter_under_a_new_name_adds_a_member(self) -> 'None':
        from pcapkit.foundation.engines.pcap import PCAP
        from pcapkit.foundation.reassembly.reassembly import ReassemblyName

        class Engine(PCAP):
            pass

        Engine.register_reassembly('Adapter_4464', lambda *args, **kwargs: None)
        member = ReassemblyName.lookup('adapter_4464')
        self.assertIs(type(member), ReassemblyName)
        (key,) = [key for key in Engine.__reassembly__ if key == 'adapter_4464']
        self.assertIs(key, member)
        self.assertNotIn('adapter_4464', PCAP.__reassembly__)

    def test_options_read_a_str_as_its_member(self) -> 'None':
        from pcapkit.foundation.options import ReassemblyOptions
        from pcapkit.foundation.reassembly.reassembly import ReassemblyName

        options = ReassemblyOptions(protocols=['IPv4', ReassemblyName.TCP, 'TCP', 'NoSuch'])
        self.assertEqual(options.protocols, ('ipv4', 'tcp', 'nosuch'))
        self.assertEqual([type(name) for name in options.protocols], [ReassemblyName, ReassemblyName, str])
        self.assertEqual(repr(options), "<ReassemblyOptions protocols=('ipv4', 'tcp', 'nosuch'), "
                                        'strict=True, store=True, timeout=None>')

    def test_the_extractor_holds_members(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.reassembly.reassembly import ReassemblyName

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = Extractor(SAMPLE, reassembly=['IPv4', 'Tcp'], store=False)
        self.addCleanup(close_extractor, extractor)
        self.assertEqual(list(extractor._reasm), [ReassemblyName.IPV4, ReassemblyName.TCP])
        for key in extractor._reasm:
            self.assertIs(type(key), ReassemblyName)

    def test_reassemble_reads_a_str_as_its_member(self) -> 'None':
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.reassembly import ReassemblyName
        from pcapkit.interface.core import reassemble
        from pcapkit.utilities.exceptions import FormatError

        self.assertIs(type(reassemble(ReassemblyName.IPV4)), IPv4)
        self.assertIs(type(reassemble('IPV4')), IPv4)
        with self.assertRaisesRegex(FormatError, r"^unsupported reassembly protocol: 'nosuch'$"):
            reassemble('nosuch')


class TestTraceFlowName(_Names, unittest.TestCase):
    """Flow tracer names."""

    table = '__traceflow__'
    members = {'TCP': 'tcp', 'UDP': 'udp', 'IP': 'ip', 'SCTP': 'sctp'}

    def names(self) -> 'type':
        from pcapkit.foundation.traceflow.traceflow import TraceFlowName
        return TraceFlowName

    def test_registering_a_new_name_adds_a_member(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.traceflow.traceflow import TraceFlow, TraceFlowName

        class Mixin(TraceFlow):  # pylint: disable=abstract-method
            pass

        self.addCleanup(Extractor.__traceflow__.pop, 'mixin_4464', None)
        self.assertIs(type(TraceFlowName.lookup('mixin_4464')), str)
        Extractor.register_traceflow('Mixin_4464', Mixin)
        member = TraceFlowName.lookup('MIXIN_4464')
        self.assertIs(type(member), TraceFlowName)
        self.assertEqual((member.name, member.value), ('MIXIN_4464', 'mixin_4464'))
        (key,) = [key for key in Extractor.__traceflow__ if key == 'mixin_4464']
        self.assertIs(key, member)
        self.assertIs(Extractor._traceflow_class('MIXIN_4464'), Mixin)

    def test_restoring_a_shipped_entry_keeps_its_member(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.traceflow.traceflow import TraceFlowName

        shipped = Extractor._shipped_traceflow[TraceFlowName.IP]
        incumbent = Extractor.__traceflow__.pop('ip')
        self.addCleanup(Extractor.__traceflow__.__setitem__, TraceFlowName.IP, incumbent)
        Extractor.register_traceflow('IP', shipped)
        (key,) = [key for key in Extractor.__traceflow__ if key == 'ip']
        self.assertIs(key, TraceFlowName.IP)

    def test_an_engine_adapter_under_a_new_name_adds_a_member(self) -> 'None':
        from pcapkit.foundation.engines.pcap import PCAP
        from pcapkit.foundation.traceflow.traceflow import TraceFlowName

        class Engine(PCAP):
            pass

        Engine.register_traceflow('Adapter_4464', lambda *args, **kwargs: None)
        member = TraceFlowName.lookup('adapter_4464')
        self.assertIs(type(member), TraceFlowName)
        (key,) = [key for key in Engine.__traceflow__ if key == 'adapter_4464']
        self.assertIs(key, member)
        self.assertNotIn('adapter_4464', PCAP.__traceflow__)

    def test_options_read_a_str_as_its_member(self) -> 'None':
        from pcapkit.foundation.options import TraceFlowOptions
        from pcapkit.foundation.traceflow.traceflow import TraceFlowName

        options = TraceFlowOptions(protocols=['Tcp', TraceFlowName.IP, 'NoSuch'])
        self.assertEqual(options.protocols, ('tcp', 'ip', 'nosuch'))
        self.assertEqual([type(name) for name in options.protocols], [TraceFlowName, TraceFlowName, str])

    def test_the_extractor_holds_members(self) -> 'None':
        import tempfile

        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.options import TraceFlowOptions
        from pcapkit.foundation.traceflow.traceflow import TraceFlowName

        with tempfile.TemporaryDirectory() as fout, warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = Extractor(SAMPLE, traceflow=TraceFlowOptions(protocols=['TCP', 'Ip'], fout=fout,
                                                                     format='json'), store=False)
            close_extractor(extractor)
        self.assertEqual(list(extractor._trace), [TraceFlowName.TCP, TraceFlowName.IP])
        for key in extractor._trace:
            self.assertIs(type(key), TraceFlowName)

    def test_trace_reads_a_str_as_its_member(self) -> 'None':
        import tempfile

        from pcapkit.foundation.traceflow.ip.traceflow import IP
        from pcapkit.foundation.traceflow.traceflow import TraceFlowName
        from pcapkit.interface.core import _traceflow_name, trace
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import FormatError

        with tempfile.TemporaryDirectory() as fout:
            self.assertIs(type(trace(TraceFlowName.IP, fout=fout, format='json')), IP)
            self.assertIs(type(trace('IP', fout=fout, format='json')), IP)
        self.assertIs(_traceflow_name(IPv4), TraceFlowName.IP)
        with self.assertRaisesRegex(FormatError, r"^unsupported flow tracing protocol: 'nosuch'$"):
            trace('nosuch')

    def test_a_callback_registrar_reads_a_str_as_its_member(self) -> 'None':
        from pcapkit.foundation.registry.foundation import register_traceflow_callback
        from pcapkit.foundation.traceflow.tcp.traceflow import TCP
        from pcapkit.foundation.traceflow.traceflow import TraceFlowName

        def callback(index: 'object') -> 'None':
            return None

        self.addCleanup(lambda: TCP.__callback_fn__.remove(callback) if callback in TCP.__callback_fn__ else None)
        register_traceflow_callback(TraceFlowName.TCP, callback)
        self.assertIn(callback, TCP.__callback_fn__)


class TestFreshProcess(unittest.TestCase):
    """A member added at runtime loads where it was never registered."""

    def test_a_new_member_unpickles_in_a_fresh_process(self) -> 'None':
        from pcapkit.foundation.reassembly.reassembly import ReassemblyName
        from pcapkit.foundation.traceflow.traceflow import TraceFlowName

        objects = (ReassemblyName.extend('fresh_4464'), TraceFlowName.extend('fresh_4464'))
        self.assertEqual([type(obj) for obj in objects], [ReassemblyName, TraceFlowName])
        code = ('import pickle, sys; objects = pickle.loads(sys.stdin.buffer.read()); '
                'print(*(f"{type(obj).__name__}.{obj.name}={obj.value}" for obj in objects))')
        done = subprocess.run([sys.executable, '-c', code], input=pickle.dumps(objects),  # nosec B603
                              capture_output=True, check=False, timeout=60, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(done.stdout.decode().split(),
                         ['ReassemblyName.FRESH_4464=fresh_4464', 'TraceFlowName.FRESH_4464=fresh_4464'])


if __name__ == '__main__':
    unittest.main()
