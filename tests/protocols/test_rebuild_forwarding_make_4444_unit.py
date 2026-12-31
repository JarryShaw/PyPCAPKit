# -*- coding: utf-8 -*-
"""#4444: the derived rebuild reads the keywords a ``make`` taking ``**kwargs`` hands on.

A subclass whose ``make`` takes only ``*args, **kwargs`` and forwards them to its
parent's names no keyword, so :meth:`ProtocolBase._make_data
<pcapkit.protocols.protocol.ProtocolBase._make_data>`, reading only its signature,
left every field out and ``make``'s defaults filled the header, with no warning.
Where ``make`` takes ``**kwargs``, the rebuild and the check of
``__rebuild_aliases__`` now read the next ``make`` up the MRO too, up to the first
taking no ``**kwargs``. The forwarding subclasses here are of Ethernet and a VLAN
tag, the link layer #4407 migrated first, and of FTP and the PCAP global header,
migrated by its step 7. A ``make`` kept to its class by ``__own_make_keywords__``
(#2286) is reached by a ``make`` that only forwards ``**kwargs``, and a ``make``
that is no plain function is read bound, as ``cls.make`` was.

"""

import functools
import types
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python control flow over octets built here, the same on every interpreter.
__tier__ = 'LATEST'


def forwarding(base: 'type', **namespace: 'Any') -> 'type':
    """Make a subclass of ``base`` whose ``make`` takes only ``*args, **kwargs`` and hands them on."""
    def make(self: 'Any', *args: 'Any', **kwargs: 'Any') -> 'Any':
        return super(klass, self).make(*args, **kwargs)

    klass = types.new_class(f'Forwarding{base.__name__}', (base,),
                            exec_body=lambda ns: ns.update(make=make, **namespace))
    return klass


def ethernet() -> 'Any':
    """An Ethernet frame whose every field differs from ``make``'s default."""
    from pcapkit.protocols.link.ethernet.protocol import Ethernet

    return Ethernet.from_fields(dst='00:11:22:33:44:55', src='66:77:88:99:aa:bb', type=0x88B5, payload=b'abcd')


class ForwardedFieldsTests(unittest.TestCase):
    """A forwarding subclass rebuilds the octets its parent does, from the info and its ``to_dict()``."""

    def check(self, base: 'type', octets: 'bytes') -> 'None':
        info = base(octets).info
        klass = forwarding(base)
        self.assertEqual(bytes(base.from_data(info)), octets)
        self.assertEqual(bytes(klass.from_data(info)), octets)
        self.assertEqual(bytes(klass.from_data(info.to_dict())), octets)

    def test_ethernet(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        self.check(Ethernet, bytes(ethernet()))

    def test_vlan(self) -> 'None':
        from pcapkit.protocols.link.c_tag.protocol import C_Tag

        # PCP 3, VID 9, then a local experimental EtherType, whose ``tci`` entry converts.
        self.check(C_Tag, bytes.fromhex('6009' '88b5') + b'xy')

    def test_ftp(self) -> 'None':
        from pcapkit.protocols.application.ftp.protocol import FTP

        self.check(FTP, b'USER anonymous\r\n')

    def test_pcap_header(self) -> 'None':
        from pcapkit.protocols.misc.pcap.header.protocol import Header

        # Its ``magic_number`` entry spreads; ``snaplen`` and ``network`` are given as they are.
        self.check(Header, bytes(Header.from_fields(byteorder='big', nanosecond=True, version_major=2,
                                                    version_minor=3, snaplen=1500, network=1)))


class OwnAndForwardedTests(unittest.TestCase):
    """A ``make`` naming keywords of its own and taking ``**kwargs`` gives the union of both."""

    def test_the_union(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        def make(self: 'Any', *, source: 'str' = '00:00:00:00:00:00', **kwargs: 'Any') -> 'Any':
            return super(klass, self).make(src=source, **kwargs)

        klass = types.new_class('Named', (Ethernet,), exec_body=lambda ns: ns.update(
            make=make, __rebuild_aliases__={'src': 'source'}))
        frame = ethernet()
        made = klass._make_data(frame.info)
        self.assertEqual(sorted(made), ['dst', 'payload', 'source', 'type'])
        self.assertEqual(bytes(klass.from_data(frame.info)), bytes(frame))


class TableCheckTests(unittest.TestCase):
    """The check of a table agrees with the rebuild on the keywords a forwarding ``make`` takes."""

    def test_an_entry_may_stand_for_a_forwarded_keyword(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        frame = ethernet()
        renamed = forwarding(Ethernet, __rebuild_aliases__={'dst': None, 'src': 'dst'})
        self.assertEqual(bytes(renamed.from_data(frame.info))[:12], bytes(frame)[6:12] + bytes(6))
        with self.assertRaises(UnexpectedKeyword) as caught:
            forwarding(Ethernet, __rebuild_aliases__={'dst': 'nosuch'})
        self.assertIn("make() takes no keyword 'nosuch'", str(caught.exception))

    def test_a_make_kept_to_its_class_is_passed_over(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        def make(self: 'Any', *, extra: 'bytes' = b'', **kwargs: 'Any') -> 'Any':
            return super(own, self).make(**kwargs)

        def override(self: 'Any', *, dst: 'str' = '00:00:00:00:00:00', **kwargs: 'Any') -> 'Any':
            return Ethernet.make(self, dst=dst, **kwargs)

        # As ``IPv6_Ext`` is (#2286): a subclass naming keywords of its own overrides its ``make``.
        own = types.new_class('Own', (Ethernet,), exec_body=lambda ns: ns.update(
            make=make, __own_make_keywords__=True))

        def named(table: 'Any') -> 'type':
            return types.new_class('Named', (own,), exec_body=lambda ns: ns.update(
                make=override, __rebuild_aliases__=table))

        frame = ethernet()
        renamed = named({'dst': None, 'src': 'dst'})
        self.assertEqual(bytes(renamed.from_data(frame.info)), bytes(frame)[6:12] + bytes(6) + bytes(frame)[12:])
        with self.assertRaises(UnexpectedKeyword) as caught:
            named({'src': 'extra'})
        self.assertIn("make() takes no keyword 'extra'", str(caught.exception))


def kept() -> 'type':
    """Make a subclass of Ethernet that keeps its ``make``'s keywords to itself, with a table for them."""
    from pcapkit.protocols.link.ethernet.protocol import Ethernet

    def make(self: 'Any', *, destination: 'str' = '00:00:00:00:00:00', source: 'str' = '00:00:00:00:00:00',
             ethertype: 'int' = 0x0800, payload: 'bytes' = b'', trailer: 'bytes' = b'', **kwargs: 'Any') -> 'Any':
        return Ethernet.make(self, dst=destination, src=source, type=ethertype, payload=payload, trailer=trailer)

    return types.new_class('Kept', (Ethernet,), exec_body=lambda ns: ns.update(
        make=make, __own_make_keywords__=True,
        __rebuild_aliases__={'dst': 'destination', 'src': 'source', 'type': 'ethertype'}))


class KeptMakeTests(unittest.TestCase):
    """A ``make`` kept to its class counts for the class itself and for a subclass only forwarding to it."""

    def test_the_class_keeps_its_own_keywords(self) -> 'None':
        frame = ethernet()
        self.assertEqual(bytes(kept().from_data(frame.info)), bytes(frame))

    def test_a_pure_forwarder_rebuilds_through_it(self) -> 'None':
        frame = ethernet()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            self.assertEqual(bytes(forwarding(kept()).from_data(frame.info)), bytes(frame))
        self.assertEqual([str(item.message) for item in caught], [])

    def test_a_pure_forwarder_takes_its_keywords(self) -> 'None':
        frame = ethernet()
        built = forwarding(kept()).from_fields(destination='00:11:22:33:44:55', source='66:77:88:99:aa:bb',
                                               ethertype=0x88B5, payload=b'abcd')
        self.assertEqual(bytes(built), bytes(frame))


class BoundMakeTests(unittest.TestCase):
    """A ``make`` that is no plain function is read bound, as ``cls.make`` binds it."""

    def test_a_partialmethod(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        klass = types.new_class('Partial', (Ethernet,), exec_body=lambda ns: ns.update(
            make=functools.partialmethod(Ethernet.make, type=0x88B5)))
        frame = ethernet()
        self.assertEqual(bytes(klass.from_data(frame.info)), bytes(frame))

    def test_a_classmethod(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        def make(cls: 'type', *, dst: 'str' = '00:00:00:00:00:00', src: 'str' = '00:00:00:00:00:00',
                 type: 'int' = 0x0800, payload: 'bytes' = b'', trailer: 'bytes' = b'',  # pylint: disable=redefined-builtin
                 **kwargs: 'Any') -> 'Any':
            return Ethernet.make(object.__new__(Ethernet), dst=dst, src=src, type=type, payload=payload,
                                 trailer=trailer)

        frame = ethernet()
        plain = types.new_class('Plain', (Ethernet,), exec_body=lambda ns: ns.update(make=classmethod(make)))
        self.assertEqual(bytes(plain.from_data(frame.info)), bytes(frame))
        renamed = types.new_class('Renamed', (Ethernet,), exec_body=lambda ns: ns.update(
            make=classmethod(make), __rebuild_aliases__={'dst': None, 'src': 'dst'}))
        self.assertEqual(bytes(renamed.from_data(frame.info)), bytes(frame)[6:12] + bytes(6) + bytes(frame)[12:])

    def test_an_unreadable_signature_is_skipped(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        class Opaque:
            """A ``make`` whose signature :func:`inspect.signature` refuses."""

            __signature__ = 'opaque'

            def __call__(self, **kwargs: 'Any') -> 'Any':
                return Ethernet.make(object.__new__(Ethernet), **kwargs)

        klass = types.new_class('Unreadable', (Ethernet,), exec_body=lambda ns: ns.update(make=Opaque()))
        built = klass.from_fields(dst='00:11:22:33:44:55', src='66:77:88:99:aa:bb', type=0x88B5, payload=b'abcd')
        self.assertEqual(bytes(built), bytes(ethernet()))


class NoForwardingTests(unittest.TestCase):
    """A ``make`` taking no ``**kwargs`` gives only its own keywords, as before."""

    def test_only_its_own_keywords(self) -> 'None':
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        def make(self: 'Any', *, dst: 'str' = '00:00:00:00:00:00', payload: 'bytes' = b'',
                 trailer: 'bytes' = b'') -> 'Any':
            return super(klass, self).make(dst=dst, payload=payload, trailer=trailer)

        klass = types.new_class('Closed', (Ethernet,), exec_body=lambda ns: ns.update(make=make))
        frame = ethernet()
        self.assertEqual(sorted(klass._make_data(frame.info)), ['dst', 'payload'])
        self.assertEqual(bytes(klass.from_data(frame.info)),
                         bytes(Ethernet.from_fields(dst='00:11:22:33:44:55', payload=b'abcd')))


if __name__ == '__main__':
    unittest.main()
