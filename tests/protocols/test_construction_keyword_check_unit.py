# -*- coding: utf-8 -*-
"""A construction keyword no signature declares is refused, not discarded.

Every ``make`` in the tree ends its signature with ``**kwargs: 'Any'`` and reads
nothing out of it, so without the check from issue #617 a keyword it does not
declare is accepted, dropped, and the field it names keeps its default. That is
the worst shape a defect can take in a packet library: the octets are wrong,
nothing says so, and the mapping that produced them reads correctly.

The cost is not hypothetical. Issue #602 was
:data:`examples.generators.option_families.tcp.TCP_BASE` asking for ``seq=1`` where
:meth:`TCP.make <pcapkit.protocols.transport.tcp.protocol.TCP.make>` spells the parameter
``seq_no``. Measured without the fix::

    declared seq = 1   built info.seq = 0
    warnings captured: []

Without the fix, every frame of ``options-tcp.pcap`` carries sequence number
``0`` while the generator says ``1``, one octet per frame, and nothing but
reading the mapping against the signature reveals it. Issues #541 and #556 are
the same family of silence.

The schema layer is not so permissive: :meth:`Schema.__update__
<pcapkit.protocols.schema.Schema.__update__>` warns
:exc:`~pcapkit.utilities.warnings.UnknownFieldWarning` for a field it does not
know (:file:`pcapkit/protocols/schema.py`). The asymmetry between the two
is what #617 is about, and
:meth:`AsymmetryTests.test_the_schema_layer_warns_where_construction_raises`
pins both halves of it in one place.

What is checked, and what is deliberately not
---------------------------------------------

The check runs in :meth:`ProtocolBase.from_fields
<pcapkit.protocols.protocol.ProtocolBase.from_fields>` rather than in ``make``,
because ``make`` is not the only consumer of the keywords it is handed:
:meth:`ProtocolBase.__post_init__
<pcapkit.protocols.protocol.ProtocolBase.__post_init__>` passes one ``**kwargs``
to the construction *and* to the parse of what it has just constructed, so a
keyword declared only by ``read`` travels through ``make`` as well.
:class:`~pcapkit.protocols.internet.hip.protocol.HIP` is the live example and
:class:`ForwardedKeywordTests` is where it is pinned; rejecting on ``make``'s
signature alone would reject correct code.

Two things are outside it, and each has a test saying so:

:meth:`ScopeTests.test_the_parse_path_refuses_an_unknown_keyword`
    Parsing. ``Proto(file, length, /, *, layer, protocol, context)`` has a
    closed signature, so Python itself refuses an unknown parse keyword with a
    :exc:`TypeError`, and the state the engines and the
    ``_import_next_layer`` implementations hand on -- ``alias``, ``packet`` and
    the rest -- travels through ``_from_parent`` instead (#2840).

:meth:`ScopeTests.test_out_of_band_keywords_are_refused_while_constructing`
    The out-of-band keywords ``_layer``, ``_protocol`` and ``__context__``,
    which configured a ``Proto(**fields)`` call. That call is gone, and
    ``from_fields`` refuses them and takes ``context`` (#2840).

And one thing is softened rather than left alone, in :class:`ReconstructionTests`:
:meth:`ProtocolBase.from_data <pcapkit.protocols.protocol.ProtocolBase.from_data>`
warns where a caller would be raised at, because the keywords it spreads came out
of :meth:`ProtocolBase._make_data
<pcapkit.protocols.protocol.ProtocolBase._make_data>` rather than out of anybody's
editor. Mismatches of exactly that kind have lost fields in silence (#1097), so
the case there builds its own rather than depending on a real one.

This module is unit tier: it constructs its own octets and reads no capture, so
it runs on a fresh checkout with nothing generated.

"""

from __future__ import annotations

import collections
import gc
import importlib.util
import inspect
import io
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): exercises metaclass, ABC or enum machinery, which differs by
#: interpreter.
__tier__ = 'ALL'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: A correct TCP header, spelled the way :meth:`TCP.make
#: <pcapkit.protocols.transport.tcp.protocol.TCP.make>` declares it. The baseline every
#: rejection below is a single-keyword departure from, so that a test failing
#: says "this keyword" rather than "something in here".
GOOD_HEADER = {
    'srcport': 50000, 'dstport': 80, 'seq_no': 1, 'ack_no': 0,
    'syn': True, 'window': 8192, 'checksum': b'\x00\x00', 'urgent': 0,
}

#: The three misspellings of #602, as ``(wrong spelling, the parameter meant)``.
MISSPELLINGS = (
    ('seq', 'seq_no'),
    ('ack_flag', 'ack'),
    ('urgent_pointer', 'urgent'),
)


def _protocol_class(**namespace: 'Any') -> 'Any':
    """Build a minimal :class:`~pcapkit.protocols.protocol.Protocol` subclass.

    Purpose-built rather than borrowed from a real protocol, because the shapes
    under test here -- a ``read`` that declares what ``make`` does not, a class
    that names a keyword in ``__keywords__`` -- have to be varied one at a time,
    and no single real protocol offers all of them. The real protocols are pinned
    by signature instead, in :class:`ForwardedKeywordTests`.

    Args:
        **namespace: Extra class attributes, e.g. an overriding ``read`` or a
            ``__keywords__``.

    Returns:
        The protocol class, whose ``make`` declares ``spam`` and nothing else.

    """
    from pcapkit.corekit.fields.misc import PayloadField
    from pcapkit.corekit.infoclass import info_final
    from pcapkit.corekit.protochain import ProtoChain
    from pcapkit.protocols.data import Data
    from pcapkit.protocols.protocol import Protocol
    from pcapkit.protocols.schema import Schema, schema_final

    @info_final
    class DummyData(Data):
        value: int = 0

    @schema_final
    class DummySchema(Schema):
        payload: bytes = PayloadField(length=lambda packet: packet['__length__'], default=b'')

    # NOTE: a ``class`` statement, not ``type()``: a generic base needs ``__mro_entries__``, and
    # ``ABCMeta`` fixes ``__abstractmethods__`` at creation, so ``read``/``make`` sit in the body.
    class DummyProtocol(Protocol[DummyData, DummySchema],
                        schema=DummySchema, data=DummyData):
        __layer__ = 'Internet'
        __proto__ = collections.defaultdict(lambda: None)

        @property
        def name(self) -> 'str':
            return 'Dummy Protocol'

        @property
        def length(self) -> 'int':
            return 2

        def read(self, length: 'int | None' = None, **kwargs: 'Any') -> 'DummyData':
            from pcapkit.protocols.misc.no_payload.protocol import NoPayload

            self._next = NoPayload.from_fields()
            self._protos = ProtoChain(type(self), self.alias, basis=self._next.protochain)
            return DummyData(value=0)

        def make(self, spam: 'bytes' = b'ab', **kwargs: 'Any') -> 'DummySchema':
            return DummySchema(payload=spam)

        @classmethod
        def index_member(cls) -> 'int':  # type: ignore[override]
            return 250

    # Overriding a method that is already concrete, so this does not reopen
    # ``__abstractmethods__``. Nothing reads the signatures until the first
    # construction, so a later assignment is still seen by the check.
    for attribute, value in namespace.items():
        setattr(DummyProtocol, attribute, value)

    _unregister(DummyProtocol)
    return DummyProtocol


def _unregister(*classes: 'Any') -> 'None':
    """Unname ``classes`` in the by-name registry, which named each as it was defined.

    :attr:`ProtocolBase.__registry__
    <pcapkit.protocols.protocol.ProtocolBase.__registry__>` belongs to the import
    every test shares, and nothing here looks a class up by name. So the module
    leaves it as found, and a second ``DummyProtocol`` warns no
    ``RegistryWarning`` (#3567). A name another class holds is left alone.

    Args:
        *classes: Protocol classes this module defined.

    """
    from pcapkit.protocols.protocol import ProtocolBase

    for klass in classes:
        name = klass.__name__.upper()
        if ProtocolBase.__registry__.get(name) is klass:
            del ProtocolBase.__registry__[name]


def _forget_classes(test: 'unittest.TestCase') -> 'None':
    """Leave no class ``test`` builds reachable once it ends (#3591).

    ``pcapkit.protocols.protocol._DECLARED_KEYWORDS`` keys each class it checks, so
    without this each one stays a ``ProtocolBase`` subclass for the rest of the
    process, and the #2511 walk in ``test_registry_wrapper_coverage_2511_unit`` finds
    its ``__proto__``. A class is a reference cycle, so it goes only once collected.

    Args:
        test: The test about to run.

    """
    from pcapkit.protocols.protocol import _DECLARED_KEYWORDS

    test.addCleanup(gc.collect)
    patcher = mock.patch.dict(_DECLARED_KEYWORDS)
    patcher.start()
    test.addCleanup(patcher.stop)  # runs first, so the collection finds them unreachable


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RejectionTests(unittest.TestCase):
    """An undeclared construction keyword raises rather than vanishing."""

    def test_each_tcp_base_misspelling_is_refused(self) -> None:
        """Each key of #602, put back one at a time, raises and is named.

        ``TCP_BASE`` is correct, so reproducing the report means
        reintroducing the misspelling. Without the fix each of these builds a
        segment whose field keeps its default -- ``seq=1`` giving ``info.seq == 0``
        -- and captures no warning at all.

        """
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import UnsupportedCall

        for wrong, right in MISSPELLINGS:
            keywords = dict(GOOD_HEADER)
            keywords[wrong] = keywords.pop(right, 0)

            with self.subTest(keyword=wrong):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    with self.assertRaises(UnsupportedCall) as context:
                        TCP.from_fields(**keywords)

                message = str(context.exception)
                self.assertIn('TCP', message)
                self.assertIn(repr(wrong), message)
                # The exception is the whole signal; nothing is also warned.
                self.assertEqual([str(item.message) for item in caught], [])

    def test_the_correct_spelling_still_builds_the_segment_it_describes(self) -> None:
        """The check rejects only what it should.

        A rejection test on its own is satisfied by a check that rejects
        everything, which would be a far worse defect than the one being fixed.
        This is the other half: the same header, spelled correctly, still
        produces the octets :rfc:`9293` puts at those offsets.

        """
        from pcapkit.protocols.transport.tcp.protocol import TCP

        segment = TCP.from_fields(**GOOD_HEADER)
        octets = bytes(segment)

        self.assertEqual(segment.info.seq, 1)
        self.assertEqual(octets[0:2], (50000).to_bytes(2, 'big'))
        self.assertEqual(octets[4:8], (1).to_bytes(4, 'big'))
        self.assertTrue(octets[13] & 0x02)

    def test_every_keyword_the_signature_declares_is_accepted(self) -> None:
        """No declared parameter of a real ``make`` is refused.

        Derived from :func:`inspect.signature` rather than from a list, so a
        parameter added to ``TCP.make`` tomorrow is covered without an edit here.
        A hand-written list is exactly the thing that would let the check drift
        into rejecting a legitimate keyword.

        """
        from pcapkit.protocols.protocol import _declared_keywords
        from pcapkit.protocols.transport.tcp.protocol import TCP

        accepted = _declared_keywords(TCP)
        for name, parameter in inspect.signature(TCP.make).parameters.items():
            # ``self`` is a parameter of the unbound function and never a keyword
            # a caller may pass, so the accepted set excludes it on purpose.
            if name == 'self' or parameter.kind not in (parameter.POSITIONAL_OR_KEYWORD,
                                                        parameter.KEYWORD_ONLY):
                continue
            with self.subTest(keyword=name):
                self.assertIn(name, accepted)

    def test_several_unexpected_keywords_are_all_reported(self) -> None:
        """The message names every offender, not just the first.

        A caller who has misspelled two keywords should learn both in one run,
        rather than fixing one and rediscovering the other.

        """
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import UnsupportedCall

        with self.assertRaises(UnsupportedCall) as context:
            TCP.from_fields(srcport=1, dstport=2, zzz_second=2, aaa_first=1)

        message = str(context.exception)
        self.assertIn(repr('aaa_first'), message)
        self.assertIn(repr('zzz_second'), message)
        # Sorted, so the message is the same however the caller ordered them.
        self.assertLess(message.index('aaa_first'), message.index('zzz_second'))

    def test_a_near_miss_is_named_in_the_message(self) -> None:
        """A misspelling one edit from a real parameter suggests it.

        The whole population this check exists for is typists, so the message
        carries the neighbour rather than making the caller open the signature.
        ``seq`` for ``seq_no`` is the exact case that cost #602 its fixture bytes.

        """
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import UnsupportedCall

        with self.assertRaises(UnsupportedCall) as context:
            TCP.from_fields(**{**GOOD_HEADER, 'seq': GOOD_HEADER['seq_no']})

        self.assertIn("did you mean 'seq_no'?", str(context.exception))

    def test_the_exception_is_the_one_the_library_already_uses(self) -> None:
        """An ``UnsupportedCall``, as for an unexpected *class* keyword, and a ``TypeError``.

        The library answers "you passed a keyword I do not accept" with
        :exc:`~pcapkit.utilities.exceptions.UnsupportedCall`, with this exact
        message shape, in the ``__init_subclass__`` of ``ProtocolBase``,
        ``Dumper``, ``Reassembly``, ``Engine`` and ``TraceFlow``, and that is an
        :exc:`AttributeError`. A reader expecting the stdlib's ``unexpected keyword
        argument`` reaches for :exc:`TypeError`, which a parse refusing an unknown
        keyword raises, so the owner ruled on #2840 that a refused construction
        keyword is both: :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`.

        """
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import BaseError, UnexpectedKeyword, UnsupportedCall

        with self.assertRaises(UnsupportedCall) as context:
            TCP.from_fields(srcport=1, no_such_tcp_field=1)

        self.assertIs(type(context.exception), UnexpectedKeyword)
        self.assertIsInstance(context.exception, BaseError)
        self.assertIsInstance(context.exception, AttributeError)
        self.assertIsInstance(context.exception, TypeError)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ForwardedKeywordTests(unittest.TestCase):
    """A keyword declared downstream of ``make`` is still accepted."""

    def setUp(self) -> None:
        _forget_classes(self)

    def test_hip_declares_extension_on_read_and_not_on_make(self) -> None:
        """The real asymmetry the check has to tolerate.

        :meth:`HIP.read <pcapkit.protocols.internet.hip.protocol.HIP.read>` declares
        ``extension``, :meth:`HIP.make <pcapkit.protocols.internet.hip.protocol.HIP.make>`
        does not, and :meth:`HIP.__post_init__
        <pcapkit.protocols.internet.hip.protocol.HIP.__post_init__>` forwards it to both --
        so ``examples/generators/option_families/hip.py``'s ``_hip_build`` passing
        ``extension=True`` on the construction path is correct code that a check
        against ``make`` alone would have broken. Asserted from the signatures, so
        it fails if either side of the asymmetry moves.

        """
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.protocol import _declared_keywords

        def keywords(method: 'Any') -> 'set[str]':
            return {
                name for name, parameter in inspect.signature(method).parameters.items()
                if parameter.kind in (parameter.POSITIONAL_OR_KEYWORD,
                                      parameter.KEYWORD_ONLY)
            }

        self.assertIn('extension', keywords(HIP.read))
        self.assertNotIn('extension', keywords(HIP.make))
        self.assertIn('extension', _declared_keywords(HIP))

    def test_tls_declares_chained_on_unpack_and_not_on_make(self) -> None:
        """The same asymmetry on ``unpack``: :meth:`TLS.unpack
        <pcapkit.protocols.application.tls.protocol.TLS.unpack>` declares ``chained``,
        which a further record in the segment is parsed with (#2517), and
        :meth:`TLS.make <pcapkit.protocols.application.tls.protocol.TLS.make>` does not.

        """
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.protocols.protocol import _declared_keywords

        def keywords(method: 'Any') -> 'set[str]':
            return {
                name for name, parameter in inspect.signature(method).parameters.items()
                if parameter.kind in (parameter.POSITIONAL_OR_KEYWORD,
                                      parameter.KEYWORD_ONLY)
            }

        self.assertIn('chained', keywords(TLS.unpack))
        self.assertNotIn('chained', keywords(TLS.make))
        self.assertIn('chained', _declared_keywords(TLS))

    def test_a_keyword_only_read_declares_is_accepted_end_to_end(self) -> None:
        """The same shape, constructed rather than inspected.

        HIP's own construction needs a valid parameter set and a matching
        version, which is a statement about HIP rather than about this check, so
        the end-to-end half is done on a protocol built for it. ``eggs`` is
        declared by ``read`` only, and the construction has to survive it.

        """
        def read(self, length: 'int | None' = None, *, eggs: 'int' = 0,
                 **kwargs: 'Any') -> 'Any':
            from pcapkit.corekit.protochain import ProtoChain
            from pcapkit.protocols.misc.no_payload.protocol import NoPayload

            self._next = NoPayload.from_fields()
            self._protos = ProtoChain(type(self), self.alias, basis=self._next.protochain)
            self.seen_eggs = eggs
            return type(self).__data__(value=eggs)

        protocol = _protocol_class(read=read)
        instance = protocol.from_fields(spam=b'ab', eggs=7)

        self.assertEqual(instance.seen_eggs, 7)
        self.assertEqual(bytes(instance), b'ab')

    def test_keywords_declared_by_a_class_attribute_are_accepted(self) -> None:
        """``__keywords__`` covers a name read out of ``**kwargs``.

        Signatures cannot show a keyword a method reads with
        ``kwargs.get('spam')`` -- which :meth:`ESP.read
        <pcapkit.protocols.internet.esp.protocol.ESP.read>` does with ``packet``, and which
        a third-party protocol may do with anything. Such a protocol names the
        keyword on the class instead, so the check has an answer other than
        "break it". Opt-in per class, so it can only exempt a name whose author
        wrote it down.

        """
        def read(self, length: 'int | None' = None, **kwargs: 'Any') -> 'Any':
            from pcapkit.corekit.protochain import ProtoChain
            from pcapkit.protocols.misc.no_payload.protocol import NoPayload

            self._next = NoPayload.from_fields()
            self._protos = ProtoChain(type(self), self.alias, basis=self._next.protochain)
            self.seen_eggs = kwargs.get('eggs')
            return type(self).__data__(value=0)

        from pcapkit.utilities.exceptions import UnsupportedCall

        undeclared = _protocol_class(read=read)
        with self.assertRaises(UnsupportedCall):
            undeclared.from_fields(spam=b'ab', eggs=7)

        declared = _protocol_class(read=read, __keywords__=frozenset({'eggs'}))
        self.assertEqual(declared.from_fields(spam=b'ab', eggs=7).seen_eggs, 7)

    def test_a_subclass_inherits_the_declarations_of_its_parents(self) -> None:
        """The accepted set is the union over the MRO, not the most derived.

        A subclass that declares its own keyword and forwards the rest must not
        make its parent's keywords unreachable, and a subclass that declares
        nothing must not lose its parent's ``__keywords__``.

        """
        from pcapkit.protocols.protocol import _declared_keywords

        parent = _protocol_class(__keywords__=frozenset({'eggs'}))

        class Child(parent):  # type: ignore[misc,valid-type]
            __keywords__ = frozenset({'beans'})

            def make(self, ham: 'bytes' = b'ab', **kwargs: 'Any') -> 'Any':
                return type(self).__schema__(payload=ham)

        _unregister(Child)
        accepted = _declared_keywords(Child)
        for name in ('eggs', 'beans', 'ham', 'spam'):
            with self.subTest(keyword=name):
                self.assertIn(name, accepted)

    def test_a_base_may_keep_its_make_keywords_to_itself(self) -> None:
        """``__own_make_keywords__`` drops a base's ``make`` once it is overridden.

        For a base whose subclasses replace ``make`` without forwarding to it, as
        :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`'s do (#2286). The
        base's ``make`` counts for the base itself and for a subclass that does
        not override it, and the marker is not inherited: an overriding
        subclass's own ``make`` is handed down as usual. ``__keywords__`` is
        unaffected.

        """
        from pcapkit.protocols.protocol import _declared_keywords
        from pcapkit.utilities.exceptions import UnsupportedCall

        base = _protocol_class(__own_make_keywords__=True,
                               __keywords__=frozenset({'eggs'}))

        class Inheriting(base):  # type: ignore[misc,valid-type]
            pass

        class Overriding(base):  # type: ignore[misc,valid-type]
            def make(self, ham: 'bytes' = b'ab', **kwargs: 'Any') -> 'Any':
                return super().make(spam=ham)  # the base's name, never the caller's

        class Grandchild(Overriding):  # type: ignore[misc,valid-type]
            def make(self, beans: 'bytes' = b'ab', **kwargs: 'Any') -> 'Any':
                return super().make(ham=beans, **kwargs)

        _unregister(Inheriting, Overriding, Grandchild)
        for klass in (base, Inheriting):
            with self.subTest(klass=klass.__name__):
                self.assertIn('spam', _declared_keywords(klass))
        self.assertEqual(bytes(Inheriting.from_fields(spam=b'xy')), b'xy')

        for klass, own in ((Overriding, {'ham'}), (Grandchild, {'ham', 'beans'})):
            with self.subTest(klass=klass.__name__):
                accepted = _declared_keywords(klass)
                self.assertNotIn('spam', accepted)
                self.assertTrue(own | {'eggs'} <= accepted)

        with self.assertRaisesRegex(UnsupportedCall, r"unexpected keyword\(s\): 'spam'"):
            Overriding.from_fields(spam=b'xy')
        # Its own keyword, and the base's ``__keywords__``.
        self.assertEqual(bytes(Overriding.from_fields(ham=b'xy', eggs=1)), b'xy')
        self.assertEqual(bytes(Grandchild.from_fields(beans=b'xy')), b'xy')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ScopeTests(unittest.TestCase):
    """What the check deliberately leaves alone."""

    def test_the_parse_path_refuses_an_unknown_keyword(self) -> None:
        """Dissection refuses a keyword its signature does not declare (#2840).

        The signature is closed, so the refusal is Python's own :exc:`TypeError`.
        The state the engines and every ``_import_next_layer`` hand down a chain
        -- ``alias`` among it -- takes ``_from_parent``, which still delivers it.

        """
        from pcapkit.protocols.transport.tcp.protocol import TCP

        octets = bytes(TCP.from_fields(**GOOD_HEADER))
        for keyword in ('no_such_field', 'alias'):
            with self.subTest(keyword=keyword), \
                    self.assertRaisesRegex(TypeError, f"unexpected keyword argument '{keyword}'"):
                TCP(io.BytesIO(octets), len(octets), **{keyword: 1})

        parsed = TCP._from_parent(io.BytesIO(octets), len(octets), alias='whatever')
        self.assertEqual(parsed.info.seq, 1)
        self.assertEqual(parsed.info.srcport.port, 50000)

    def test_a_direct_make_call_is_not_checked(self) -> None:
        """The limitation, recorded rather than left to be discovered.

        The check sits in :meth:`ProtocolBase.from_fields
        <pcapkit.protocols.protocol.ProtocolBase.from_fields>`, which hands the
        keywords on, so ``SomeProtocol.from_fields(...)`` is covered and a *direct*
        ``SomeProtocol.make(...)`` is not: it still absorbs an undeclared keyword
        and discards it. ``object.__new__(cls).make(**kwargs)`` is the idiom that
        reaches it -- used by several modules of this suite, and by
        :meth:`HTTP.make <pcapkit.protocols.application.http.protocol.HTTP.make>` itself to
        reach its versioned implementation.

        Closing it would mean interposing on every ``make``
        implementation rather than on the one place their keywords meet, which is
        a larger change than #617. Written down here because the alternative is
        somebody inferring from the docstrings that ``make`` validates, and because
        if the gap is ever closed this test goes red and gets deleted.

        """
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        bare = object.__new__(IPv4)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            schema = bare.make(offst=5, protocl=6, payload=b'\xaa' * 8)

        # Both keywords are misspellings -- ``offset`` and ``protocol`` -- and both
        # go the way they always did: absorbed, dropped, nothing said.
        self.assertFalse(hasattr(schema, 'offst'))
        self.assertEqual([str(item.message) for item in caught], [])

    def test_out_of_band_keywords_are_refused_while_constructing(self) -> None:
        """The keywords that configured a ``Proto(**fields)`` call are gone (#2840).

        ``_layer``, ``_protocol`` and ``__context__``, which configured that call
        rather than naming a field, are refused by :meth:`ProtocolBase.from_fields
        <pcapkit.protocols.protocol.ProtocolBase.from_fields>` and by the call
        itself, which constructs again (#3081); both take ``context``, and
        ``OUT_OF_BAND_KEYWORDS`` that listed them is removed. ``__packet__``, which
        the schema layer reads, is still taken.

        """
        import pcapkit.protocols.protocol as module
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        self.assertEqual(TCP(**GOOD_HEADER).data, TCP.from_fields(**GOOD_HEADER).data)
        for keyword in ('_layer', '_protocol', '__context__'):
            for build in (TCP, TCP.from_fields):
                with self.subTest(keyword=keyword, build=build.__name__), self.assertRaises(UnexpectedKeyword):
                    build(**GOOD_HEADER, **{keyword: None})

        segment = TCP.from_fields(**GOOD_HEADER, context=None, __packet__={})
        self.assertEqual(segment.info.seq, 1)
        self.assertFalse(hasattr(module, 'OUT_OF_BAND_KEYWORDS'))

    def test_from_data_survives_the_injected_packet_keyword(self) -> None:
        """Rebuilding a parsed packet is not a caller misspelling something.

        :meth:`ProtocolBase.__init__ <pcapkit.protocols.protocol.ProtocolBase.__init__>`
        injects ``packet=self.packet.payload`` into every parsed ``_info``, which
        ``data.to_dict()`` carries -- so ``from_data`` would hand ``packet`` to a
        ``make`` that very often does not declare it.
        :class:`~pcapkit.protocols.misc.no_payload.protocol.NoPayload` is the case
        that matters, because :meth:`ProtocolBase._make_payload
        <pcapkit.protocols.protocol.ProtocolBase._make_payload>` reaches it for the
        innermost layer of every packet: refusing ``packet`` breaks ``from_data``
        for all of them. Measured with ``_make_data`` keeping it::

            UnsupportedCall: NoPayload: unexpected keyword(s): 'packet'

        The default :meth:`ProtocolBase._make_data
        <pcapkit.protocols.protocol.ProtocolBase._make_data>` leaves it out unless
        the protocol declares it (#2840).

        What is asserted is that the rebuild happens at all. Whether it reproduces
        the original octets is a separate question about ``from_data``'s fidelity,
        which this test does not pin.

        """
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        octets = bytes(IPv4.from_fields(src='127.0.0.1', dst='127.0.0.2'))
        parsed = IPv4(io.BytesIO(octets), len(octets))
        rebuilt = IPv4.from_data(parsed.info)

        self.assertIsInstance(rebuilt, IPv4)
        self.assertEqual(rebuilt.info.src, parsed.info.src)
        self.assertEqual(rebuilt.info.dst, parsed.info.dst)

    def test_a_dispatcher_may_decline_the_check(self) -> None:
        """``__keywords__ = None`` skips it, for a protocol that cannot enumerate.

        :meth:`HTTP.make <pcapkit.protocols.application.http.protocol.HTTP.make>` declares
        only ``version`` and forwards every other keyword to
        :class:`HTTPv1 <pcapkit.protocols.application.httpv1.protocol.HTTPv1>` or
        :class:`HTTPv2 <pcapkit.protocols.application.httpv2.protocol.HTTPv2>` according to
        that value, so no fixed set of names is correct for it. Measured without
        the opt-out::

            UnsupportedCall: HTTP: unexpected keyword(s): 'http_version', 'method', 'uri'

        Asserted through the real class rather than a dummy, because the point is
        that this one protocol declines and the rest do not. The construction
        succeeds, and the packet it builds -- ``b'GET / HTTP/1.1\\r\\n\\r\\n'``,
        which only :class:`HTTPv1 <pcapkit.protocols.application.httpv1.protocol.HTTPv1>`'s
        ``make`` produces from these keywords -- is the proof that they reached
        the delegate rather than being refused on the way.

        The packet reads back as HTTP/1.1 (#1041), although it carries no
        header fields.
        :meth:`HTTPUnitTests.test_http_construction_reaches_the_versioned_make_callee`
        pins the same outcome from the HTTP side.

        """
        from pcapkit.protocols.application.http.protocol import HTTP
        from pcapkit.protocols.application.httpv1.protocol import HTTPv1
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2
        from pcapkit.protocols.protocol import _declared_keywords
        from pcapkit.protocols.transport.tcp.protocol import TCP

        self.assertIsNone(_declared_keywords(HTTP))
        self.assertIsNotNone(_declared_keywords(TCP))

        # The opt-out is not inherited. Both versioned classes declare their
        # keywords in full, and exempting them along with their base would forgo
        # the check on the HTTP classes that can carry it -- measured
        # without the ``klass is cls`` guard, every HTTP subclass comes back
        # unchecked.
        for versioned, keyword in ((HTTPv1, 'http_version'), (HTTPv2, 'sid')):
            with self.subTest(protocol=versioned.__module__):
                accepted = _declared_keywords(versioned)
                self.assertIsNotNone(accepted)
                self.assertIn(keyword, accepted)

        proto = HTTP.from_fields(version=1, http_version='1.1', method='GET', uri='/')
        self.assertEqual(proto.data, b'GET / HTTP/1.1\r\n\r\n')
        self.assertEqual(proto.version, '1.1')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ReconstructionTests(unittest.TestCase):
    """``from_data`` warns where a caller would be raised at, and why."""

    def setUp(self) -> None:
        _forget_classes(self)

    def test_from_data_warns_instead_of_raising(self) -> None:
        """A ``_make_data`` key the signature does not take is audible, not fatal.

        :meth:`ProtocolBase.from_data <pcapkit.protocols.protocol.ProtocolBase.from_data>`
        spreads whatever :meth:`ProtocolBase._make_data
        <pcapkit.protocols.protocol.ProtocolBase._make_data>` returned into
        ``__init__``, so nobody typed those keywords: a mismatch is a defect in the
        protocol's own pair of mappings, and the caller who meets it cannot fix it.
        Raising there would also convert a latent defect of that shape into a
        broken ``from_data``.

        ``L2TPv2`` is subclassed with a ``_make_data`` that returns one key no
        signature declares, so the case does not depend on a real mismatch that
        will itself be fixed.

        """
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2
        from pcapkit.utilities.warnings import UnknownFieldWarning

        class Mismatched(L2TPv2):
            @classmethod
            def _make_data(cls, data: 'Any') -> 'dict[str, Any]':
                return {**super()._make_data(data), 'prio': True}

        octets = bytes(L2TPv2.from_fields(version=2, tunnel_id=1, session_id=2, payload=b'ab'))
        parsed = L2TPv2(io.BytesIO(octets), len(octets))

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            rebuilt = Mismatched.from_data(parsed.info)

        self.assertIsInstance(rebuilt, Mismatched)
        messages = [item for item in caught
                    if isinstance(item.message, UnknownFieldWarning)]
        self.assertEqual(len(messages), 1, [str(item.message) for item in caught])
        self.assertIn("'prio'", str(messages[0].message))
        self.assertIn('_make_data', str(messages[0].message))


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class AsymmetryTests(unittest.TestCase):
    """The two layers, and what each does with a name it does not know."""

    def test_the_schema_layer_warns_where_construction_raises(self) -> None:
        """One unknown name, two layers, both of them audible.

        This is the asymmetry #617 reported, asserted from both ends so that it
        cannot drift apart again unnoticed. The schema keeps warning rather than
        raising: :meth:`Schema.__update__
        <pcapkit.protocols.schema.Schema.__update__>` is the constructor of
        every schema in the tree and runs on the parse path too, so tightening it
        is a separate change with a far wider blast radius -- deliberately out of
        scope here, and recorded as such.

        """
        from pcapkit.protocols.transport.tcp.schema import TCP as Schema_TCP
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import UnsupportedCall
        from pcapkit.utilities.warnings import UnknownFieldWarning

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            Schema_TCP(srcport=1, dstport=2, no_such_field=3)

        self.assertEqual([type(item.message) for item in caught], [UnknownFieldWarning])
        self.assertIn('not a valid field name', str(caught[0].message))

        with self.assertRaises(UnsupportedCall):
            TCP.from_fields(srcport=1, dstport=2, no_such_field=3)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SentinelTests(unittest.TestCase):
    """The absent-key marker is an instance of a named class, not a bare object.

    :func:`~pcapkit.protocols.protocol._declared_keywords` has to tell three
    answers apart when it reads ``__keywords__`` out of a class
    :attr:`~object.__dict__`: a set of names, the :obj:`None` that declines the
    check, and the key not being there at all. :obj:`None` is taken by the second
    of those -- :attr:`ProtocolBase.__keywords__
    <pcapkit.protocols.protocol.ProtocolBase.__keywords__>` is typed
    ``Optional[frozenset[str]]`` and :class:`~pcapkit.protocols.application.http.protocol.HTTP`
    sets it -- so the third needs a marker of its own.

    That marker is :data:`~pcapkit.corekit.sentinels.ABSENT`, an instance of
    :class:`~pcapkit.corekit.sentinels.AbsentType` following
    :class:`~pcapkit.corekit.sentinels.NoValueType`, which is how this library
    already spells a singleton marker. It is not a bare ``object()`` (#640): a
    bare ``object()`` has no name in a traceback, no informative :func:`repr`,
    and no type a checker can hold anyone to.

    The tests here split into two pairs, and the split is worth knowing before
    reading them:

    :meth:`test_the_absent_marker_is_an_instance_of_its_own_type` and
    :meth:`test_the_absent_marker_cannot_be_confused_with_another_singleton`
        pin the marker's *shape*. Both name ``ABSENT``, so against a bare
        ``object()`` marker they fail at the import -- which makes them a check
        on the name, with the substance behind the gate.

    :meth:`test_the_absent_marker_never_reaches_the_accepted_names` and
    :meth:`test_the_three_answers_stay_distinct_across_the_swap`
        pin the *behaviour*, and **both pass against a bare** ``object()``
        **too**. That is the point of them rather than a weakness: they are the
        evidence that the marker's type changes no behaviour, which a shape
        assertion cannot give. What
        they catch is the mistake this kind of swap actually makes -- comparing
        against a second instance of the right class, which reads correctly and
        typechecks -- measured by mutating the ``.get`` default to a fresh
        ``AbsentType()``, at which point both fail with ``TypeError:
        'AbsentType' object is not iterable`` from ``names.update(keywords)``
        while both shape tests pass through the mutation unharmed.

    So neither pair is sufficient alone: the first pair cannot tell a correct
    marker from a correctly-named broken one, and the second cannot tell
    ``object()`` from a typed singleton.

    """

    def setUp(self) -> None:
        _forget_classes(self)

    def test_the_absent_marker_is_an_instance_of_its_own_type(self) -> None:
        """It has a type of its own, and the falsiness the convention carries."""
        from pcapkit.corekit.sentinels import ABSENT, NO_VALUE, AbsentType, NoValueType

        self.assertIsInstance(ABSENT, AbsentType)

        # The point of #640: ``type(object())`` is ``object``,
        # which says nothing about what the value is for.
        self.assertIsNot(type(ABSENT), object)

        # Falsy, exactly as ``NO_VALUE`` is.
        self.assertFalse(ABSENT)
        self.assertFalse(NO_VALUE)

        # And ``@final``. ``typing.final`` only records ``__final__`` on the
        # decorated class from 3.11 on, and 3.10 is in the CI matrix, so the two
        # cases are spelled out rather than folded into one ``getattr`` comparison
        # of two defaults -- that form reads as an assertion but degrades to
        # ``None == None`` below 3.11, passing whether or not either class is
        # decorated at all. ``NoValueType`` is the probe for which case this is,
        # so the two classes cannot drift apart either way.
        if hasattr(NoValueType, '__final__'):
            self.assertIs(AbsentType.__final__, True)  # type: ignore[attr-defined]
        else:  # pragma: no cover
            self.assertFalse(hasattr(AbsentType, '__final__'))

        # A bare ``object()`` reads as ``<object object at 0x...>``; this reads
        # as its own name, as ``None`` does.
        self.assertEqual(repr(ABSENT), 'ABSENT')

    def test_the_absent_marker_cannot_be_confused_with_another_singleton(self) -> None:
        """No other singleton in the library answers an ``is`` against it.

        :data:`~pcapkit.corekit.sentinels.NO_VALUE` is the near neighbour and
        the one deliberately *not* reused here: it is documented as the default
        value of :attr:`FieldBase.default
        <pcapkit.corekit.fields.field.FieldBase.default>` and means "no value was
        given", where this one means "this key is not here". Sharing an instance
        between the two would make either site's marker satisfy the other's test.

        """
        from pcapkit.corekit.sentinels import ABSENT, NO_VALUE, AbsentType, NoValueType

        self.assertIsNot(ABSENT, NO_VALUE)
        self.assertNotIsInstance(ABSENT, NoValueType)
        self.assertNotIsInstance(NO_VALUE, AbsentType)

        # Nor does it compare *equal* to any of them: neither class defines
        # ``__eq__``, so identity is the only way either is ever true, and this
        # says so rather than leaving it to be assumed.
        for other in (None, NotImplemented, Ellipsis, NO_VALUE, object(), frozenset(), ''):
            with self.subTest(other=type(other).__name__):
                self.assertIsNot(ABSENT, other)
                self.assertFalse(ABSENT == other)

    def test_the_absent_marker_never_reaches_the_accepted_names(self) -> None:
        """A class with no ``__keywords__`` anywhere in its MRO still reads clean.

        The failure mode this pins is an identity comparison against the wrong
        singleton: the marker then falls through to ``names.update(keywords)``,
        which raises :exc:`TypeError` because it is not iterable, or -- worse, if
        it ever were -- lands in the accepted set as a member that is not a
        keyword name at all. Asserted against a plain class rather than a
        protocol, because :class:`~pcapkit.protocols.protocol.ProtocolBase`
        declares ``__keywords__`` itself, so no protocol ever reaches the branch
        with the whole MRO silent.

        """
        from pcapkit.protocols.protocol import _declared_keywords

        class Bare:
            """No ``__keywords__``, so every class in the MRO takes the absent branch."""

            def make(self, spam: 'int' = 0, **kwargs: 'Any') -> 'None':
                """Declare one keyword, so the result is not merely empty."""

        self.assertNotIn('__keywords__', Bare.__dict__)
        self.assertNotIn('__keywords__', object.__dict__)

        declared = _declared_keywords(Bare)

        self.assertEqual(declared, frozenset({'spam'}))

    def test_the_three_answers_stay_distinct_across_the_swap(self) -> None:
        """Absent, :obj:`None`, and a declared set are still three outcomes.

        A marker that is falsy -- which this one is, following the convention --
        would be read as an opt-out by any ``if not keywords`` written later, and
        an empty ``frozenset()`` is the value that makes the two
        indistinguishable under truthiness while staying distinct under ``is``.
        So the empty set is checked alongside the populated one.

        """
        from pcapkit.protocols.protocol import _declared_keywords

        # Declined: the class names ``None`` itself.
        self.assertIsNone(_declared_keywords(_protocol_class(__keywords__=None)))

        # Declared, and falsy. Still checked, and ``spam`` still comes off ``make``.
        empty = _declared_keywords(_protocol_class(__keywords__=frozenset()))
        self.assertIsNotNone(empty)
        self.assertIn('spam', empty)

        # Declared and populated, and inherited from neither of the above.
        named = _declared_keywords(_protocol_class(__keywords__=frozenset({'ham'})))
        self.assertIsNotNone(named)
        self.assertIn('ham', named)
        self.assertIn('spam', named)

        # Absent: nothing of its own, so it takes ``ProtocolBase``'s set.
        absent = _declared_keywords(_protocol_class())
        self.assertIsNotNone(absent)
        self.assertNotIn('ham', absent)
        self.assertIn('spam', absent)


if __name__ == '__main__':
    unittest.main()
