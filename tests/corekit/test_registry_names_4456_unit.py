# -*- coding: utf-8 -*-
"""GitHub issue #4456: protocol names, layers and dump formats are ``StrEnum`` members.

The owner's rulings on #4368 (Q10, Q12) extend its engine names to three open
registries. These checks pin:

* :class:`~pcapkit.corekit.registry.RegistryName`, the shared base: a member is the
  registry key, a :class:`str` is read as the member it names, and registering a new
  name adds one;
* :class:`~pcapkit.dumpkit.common.DumpFormat`, which keys both ``__output__``
  registries, matched in its case only, as the registries match a format;
* :class:`~pcapkit.protocols.protocol.Layer`, which every protocol's ``__layer__``
  holds and ``layer=`` reads in any case, and which a protocol class naming a new
  layer adds to, unless no layer can be so named;
* :class:`~pcapkit.protocols.protocol.ProtocolName`, which keys
  :attr:`ProtocolBase.__registry__ <pcapkit.protocols.protocol.ProtocolBase.__registry__>`
  and which a protocol class registered under a new name adds to.

"""
from __future__ import annotations

import enum
import os
import pickle
import subprocess  # nosec B404
import sys
import tempfile
import unittest
import warnings
from unittest import mock

from tests._support import close_extractor

#: Test tier (#1958): enumeration members and registrations, the same on every interpreter.
__tier__ = 'LATEST'

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SAMPLE = os.path.join(ROOT, 'examples', 'captures', 'in.pcap')


class TestRegistryName(unittest.TestCase):
    """The base reads a key as its member, keeps an unknown one, and grows."""

    def test_lookup_and_extend(self) -> 'None':
        from pcapkit.corekit.registry import RegistryName

        class Names(RegistryName):
            ALPHA = 'alpha'

        self.assertTrue(issubclass(Names, enum.StrEnum))
        self.assertIs(Names.lookup('alpha'), Names.ALPHA)
        self.assertIs(Names('alpha'), Names.ALPHA)
        # the base folds nothing
        self.assertEqual(Names.lookup('ALPHA'), 'ALPHA')
        self.assertIs(type(Names.lookup('ALPHA')), str)
        self.assertEqual(Names.lookup(1), 1)
        member = Names.extend('Beta')
        self.assertIs(type(member), Names)
        self.assertEqual((member.name, member.value), ('BETA', 'Beta'))
        self.assertIs(Names.extend('Beta'), member)
        self.assertIsNone(Names.extend(None))
        # ``BETA`` names a member of another value already, so the new one is suffixed
        upper = Names.extend('BETA')
        self.assertIs(type(upper), Names)
        self.assertEqual((upper.name, upper.value), ('BETA_2', 'BETA'))
        self.assertIs(Names.lookup('Beta'), member)

    def test_a_memberless_subclass_builds_no_enumeration(self) -> 'None':
        from pcapkit.corekit.registry import RegistryName

        class Empty(RegistryName):
            pass

        self.assertEqual(Empty.lookup('x'), 'x')
        self.assertIs(type(Empty.extend('x')), Empty)

    def test_an_unholdable_name_stays_a_str(self) -> 'None':
        from pcapkit.corekit.registry import RegistryName

        class Names(RegistryName):
            ALPHA = 'alpha'

        with mock.patch('pcapkit.corekit.registry.aenum.extend_enum', side_effect=TypeError):
            self.assertIs(type(Names.extend('gamma')), str)

    def test_a_folding_subclass_reads_any_case(self) -> 'None':
        from pcapkit.corekit.registry import RegistryName

        class Names(RegistryName):
            ALPHA = 'Alpha'

            @classmethod
            def _fold(cls, name: 'str') -> 'str':
                return name.upper()

        self.assertIs(Names('aLpHa'), Names.ALPHA)
        self.assertIs(Names.extend('ALPHA'), Names.ALPHA)

    def test_a_member_shows_as_its_str(self) -> 'None':
        from pcapkit.dumpkit.common import DumpFormat
        from pcapkit.foundation.options import DumpOptions, TraceFlowOptions
        from pcapkit.protocols.protocol import Layer

        self.assertEqual(repr(DumpFormat.JSON), "'json'")
        self.assertEqual(f'{Layer.LINK!r} {Layer.LINK}', "'Link' Link")
        self.assertIn("format='tree'", repr(DumpOptions(fout='x')))
        self.assertIn("format='pcap'", repr(TraceFlowOptions(protocols=['tcp'])))

    def test_a_member_added_at_runtime_loads_in_a_fresh_process(self) -> 'None':
        from pcapkit.dumpkit.common import DumpFormat
        from pcapkit.foundation.options import DumpOptions
        from pcapkit.protocols.protocol import Layer

        objects = (DumpFormat.extend('fresh4456'), Layer.extend('Fresh4456'), DumpFormat.JSON,
                   DumpOptions(fout='x', format='fresh4456'))
        self.assertTrue(all(isinstance(member, (DumpFormat, Layer)) for member in objects[:3]))
        code = ('import pickle, sys; objects = pickle.loads(sys.stdin.buffer.read()); '
                'print([(type(o).__name__, str(o)) for o in objects[:3]], type(objects[3].format).__name__)')
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, (ROOT, os.environ.get('PYTHONPATH')))))
        done = subprocess.run([sys.executable, '-c', code], input=pickle.dumps(objects),  # nosec B603
                              capture_output=True, env=env, timeout=60, check=False)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(done.stdout.decode().strip(),
                         "[('DumpFormat', 'fresh4456'), ('Layer', 'Fresh4456'), ('DumpFormat', 'json')] DumpFormat")


class TestDumpFormat(unittest.TestCase):
    """``DumpFormat`` keys both output registries and grows with them."""

    def test_members_key_both_registries(self) -> 'None':
        from pcapkit.dumpkit.common import DumpFormat
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.traceflow.traceflow import TraceFlow
        from pcapkit.interface import core

        self.assertEqual([str(member) for member in DumpFormat][:9],
                         ['pcap', 'cap', 'pcapng', 'plist', 'xml', 'json', 'tree', 'text', 'txt'])
        for registry in (Extractor.__output__, TraceFlow.__output__):
            self.assertTrue(all(type(key) is DumpFormat for key in registry))
        for macro, member in ((core.TREE, DumpFormat.TREE), (core.JSON, DumpFormat.JSON),
                              (core.PLIST, DumpFormat.PLIST), (core.PCAP, DumpFormat.PCAP),
                              (core.PCAP_NG, DumpFormat.PCAPNG)):
            with self.subTest(macro=member.name):
                self.assertIs(macro, member)

    def test_a_format_matches_in_its_case_only(self) -> 'None':
        from pcapkit.dumpkit.common import DumpFormat
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.options import DumpOptions, TraceFlowOptions
        from pcapkit.utilities.exceptions import FormatError

        self.assertIs(DumpOptions(fout='x', format='json').format, DumpFormat.JSON)
        self.assertIs(DumpOptions(fout='x').format, DumpFormat.TREE)
        self.assertIs(TraceFlowOptions(protocols=['tcp'], format='plist').format, DumpFormat.PLIST)
        self.assertIs(TraceFlowOptions(protocols=['tcp']).format, DumpFormat.PCAP)
        self.assertIs(type(DumpOptions(fout='x', format='JSON').format), str)
        with tempfile.TemporaryDirectory() as root, \
                self.assertRaisesRegex(FormatError, r"^unknown output format: 'JSON'$"):
            Extractor.make_name(SAMPLE, DumpOptions(fout=os.path.join(root, 'out'), format='JSON'))

    def test_names_differing_only_in_case_each_get_a_member(self) -> 'None':
        from pcapkit.dumpkit.common import DumpFormat

        members = [DumpFormat.extend(name) for name in ('Case4456', 'case4456', 'CASE4456', 'JSON')]
        self.assertTrue(all(type(member) is DumpFormat for member in members))
        self.assertEqual([member.value for member in members], ['Case4456', 'case4456', 'CASE4456', 'JSON'])
        self.assertEqual(members[0].name, 'CASE4456')
        self.assertEqual(len({member.name for member in members} | {DumpFormat.JSON.name}), 5)
        self.assertIs(DumpFormat.lookup('json'), DumpFormat.JSON)
        self.assertIs(DumpFormat.lookup('JSON'), members[3])

    def test_the_output_format_is_a_member(self) -> 'None':
        import pcapkit
        from pcapkit.dumpkit.common import DumpFormat
        from pcapkit.foundation.options import DumpOptions

        with tempfile.TemporaryDirectory() as root, warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extraction = pcapkit.extract(SAMPLE, dump=DumpOptions(fout=os.path.join(root, 'out'), format='json'))
            self.assertIs(extraction.format, DumpFormat.JSON)
            self.assertTrue(os.path.exists(os.path.join(root, 'out.json')))

    def test_registering_a_new_format_adds_a_member(self) -> 'None':
        from dictdumper import JSON

        from pcapkit.dumpkit.common import DumpFormat
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.registry.foundation import register_dumper
        from pcapkit.foundation.traceflow.traceflow import TraceFlow

        name = 'json_4456'
        try:
            register_dumper(name, JSON, ext='.j4456')
            member = DumpFormat.lookup(name)
            self.assertIs(type(member), DumpFormat)
            self.assertEqual(member.name, name.upper())
            for registry in (Extractor.__output__, TraceFlow.__output__):
                self.assertIs(next(key for key in registry if key == name), member)
        finally:
            Extractor.__output__.pop(name, None)
            TraceFlow.__output__.pop(name, None)

    def test_the_json_fallback_keeps_its_warning(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.options import DumpOptions
        from pcapkit.utilities.warnings import FormatWarning

        with tempfile.TemporaryDirectory() as root:
            with self.assertWarnsRegex(FormatWarning, r"does not support output format 'pcap'; using 'json'"):
                extraction = Extractor(SAMPLE, engine='dpkt', auto=False,
                                       dump=DumpOptions(fout=os.path.join(root, 'out'), format='pcap'))
            self.assertEqual(extraction._fext, 'json')  # pylint: disable=protected-access
            close_extractor(extraction)


class TestLayer(unittest.TestCase):
    """``Layer`` is what ``__layer__`` holds, read in any case, and grows with protocols."""

    def test_members(self) -> 'None':
        from pcapkit.interface import core
        from pcapkit.protocols.application.application import Application
        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.protocol import Layer
        from pcapkit.protocols.transport.transport import Transport

        self.assertEqual([str(member) for member in Layer][:4], ['Link', 'Internet', 'Transport', 'Application'])
        for base, member in ((Link, Layer.LINK), (Internet, Layer.INTERNET),
                             (Transport, Layer.TRANSPORT), (Application, Layer.APPLICATION)):
            with self.subTest(layer=member.name):
                self.assertIs(base.__layer__, member)
                self.assertIs(Layer(member.lower()), member)
                self.assertIs(Layer(member.upper()), member)
        for macro, member in ((core.LINK, Layer.LINK), (core.INET, Layer.INTERNET),
                              (core.TRANS, Layer.TRANSPORT), (core.APP, Layer.APPLICATION)):
            with self.subTest(macro=member.name):
                self.assertIs(macro, member)
        self.assertEqual(core.RAW, 'none')

    def test_layer_reads_any_case(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.protocol import Layer
        from pcapkit.utilities.exceptions import FormatError

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            # the stop reaches the protocols lower-cased, as it did before ``Layer``;
            # ``'lin\u212a'`` (KELVIN SIGN) lower-cases to ``'link'``, ``'l\u0131nk'`` does not
            for layer, stop in (('internet', 'internet'), ('TRANSPORT', 'transport'),
                                (Layer.LINK, 'link'), (IPv4, 'internet'), ('lin\u212a', 'link'),
                                ('none', None), ('NONE', None), ('', None), (None, None)):
                with self.subTest(layer=layer):
                    extraction = Extractor(SAMPLE, layer=layer)  # type: ignore[arg-type]
                    self.assertEqual(extraction._exlyr, stop)  # pylint: disable=protected-access
                    self.assertIs(type(extraction._exlyr), type(stop))  # pylint: disable=protected-access
                    close_extractor(extraction)
        with self.assertRaisesRegex(FormatError, r"^unknown layer: 'l\u0131nk'"):
            Extractor(SAMPLE, layer='l\u0131nk')  # type: ignore[arg-type]
        # a layer another test's protocol added may be listed before ``'none'``
        with self.assertRaisesRegex(FormatError, r"^unknown layer: 'session'; expected one of 'link', "
                                                 r"'internet', 'transport', 'application', (.*, )?'none'$"):
            Extractor(SAMPLE, layer='session')  # type: ignore[arg-type]

    def test_a_protocol_naming_a_new_layer_adds_it(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.protocols.protocol import Layer, ProtocolBase

        class Session4456(ProtocolBase):  # pylint: disable=abstract-method
            __layer__ = 'Session4456'  # type: ignore[assignment]

        member = Session4456.__layer__
        self.assertIs(type(member), Layer)
        self.assertEqual((member.name, member.value), ('SESSION4456', 'Session4456'))
        self.assertIs(Layer('session4456'), member)
        self.assertIsNone(ProtocolBase._check_stops('SESSION4456', None))  # pylint: disable=protected-access

        class Linked4456(ProtocolBase):  # pylint: disable=abstract-method
            __layer__ = 'LINK'  # type: ignore[assignment]

        self.assertIs(Linked4456.__layer__, Layer.LINK)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extraction = Extractor(SAMPLE, layer='session4456')  # type: ignore[arg-type]
        self.assertEqual(extraction._exlyr, 'session4456')  # pylint: disable=protected-access
        close_extractor(extraction)

    def test_a_name_no_layer_can_hold_stays_a_str(self) -> 'None':
        from pcapkit.protocols.protocol import Layer, ProtocolBase

        before = list(Layer)
        for name in ('', 'none', 'NONE', 'Link ', ' Session4456'):
            with self.subTest(name=name):
                protocol = type('Odd4456', (ProtocolBase,), {'__layer__': name})
                self.assertEqual(protocol.__layer__, name)
                self.assertIs(type(protocol.__layer__), str)
        self.assertEqual(list(Layer), before)


class TestProtocolName(unittest.TestCase):
    """``ProtocolName`` keys the protocol registry, reads a name in any case, and grows."""

    def test_members_key_the_registry(self) -> 'None':
        from pcapkit.protocols.protocol import ProtocolBase, ProtocolName

        self.assertTrue(all(type(key) is ProtocolName for key in ProtocolBase.__registry__))
        self.assertTrue(set(ProtocolBase._shipped_registry) <= set(ProtocolName))  # pylint: disable=protected-access
        self.assertIs(ProtocolName('ipv4'), ProtocolName.IPV4)  # type: ignore[attr-defined]
        self.assertEqual(ProtocolName.lookup('HTTP/2'), 'HTTP/2')
        self.assertIs(type(ProtocolName.lookup('HTTP/2')), str)

    def test_a_new_protocol_adds_its_name(self) -> 'None':
        from pcapkit.protocols.protocol import Protocol, ProtocolBase, ProtocolName

        try:
            class Probe4456(Protocol):  # pylint: disable=unused-variable
                name = 'Probe'  # type: ignore[assignment]
                length = 0  # type: ignore[assignment]

                def read(self, length: 'int | None' = None, **kwargs: 'object') -> 'None':  # type: ignore[override]
                    return None

                def make(self, **kwargs: 'object') -> 'None':  # type: ignore[override]
                    return None

                @classmethod
                def index_member(cls) -> 'None':  # type: ignore[override]
                    return None

            member = ProtocolName.lookup('probe4456')
            self.assertIs(type(member), ProtocolName)
            self.assertEqual(member, 'PROBE4456')
            self.assertIs(next(key for key in ProtocolBase.__registry__ if key == 'PROBE4456'), member)

            class Replaced4456(ProtocolBase):  # pylint: disable=abstract-method
                pass

            ProtocolBase.register_protocol(Replaced4456)
            self.assertIs(type(ProtocolName.lookup('replaced4456')), ProtocolName)
        finally:
            ProtocolBase.__registry__.pop('PROBE4456', None)
            ProtocolBase.__registry__.pop('REPLACED4456', None)

    def test_the_protocol_stop_is_kept_as_given(self) -> 'None':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.protocols.protocol import ProtocolName

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            # the engines' warnings show the stop, so it stays as the caller spelt it
            for protocol, stop in (('tcp', 'tcp'), ('HTTP/2', 'HTTP/2'),
                                   (ProtocolName.IPV6, ProtocolName.IPV6), (None, None)):  # type: ignore[attr-defined]
                with self.subTest(protocol=protocol):
                    extraction = Extractor(SAMPLE, protocol=protocol)  # type: ignore[arg-type]
                    self.assertEqual(extraction._exptl, stop)  # pylint: disable=protected-access
                    self.assertIs(type(extraction._exptl), type(stop))  # pylint: disable=protected-access
                    close_extractor(extraction)


if __name__ == '__main__':
    unittest.main()
