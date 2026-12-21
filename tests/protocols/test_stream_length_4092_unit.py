# -*- coding: utf-8 -*-
"""A parse given a stream reads it to ``length``, however large, as it reads :obj:`bytes` (#4092).

Each read asked for all of ``length`` at once, so a stream given a ``length`` past
:data:`sys.maxsize` raised :exc:`OverflowError`, where the same octets given as
:obj:`bytes` parsed to their end, and one that cannot seek raised :exc:`MemoryError`
from ``2 ** 40``.

"""

from __future__ import annotations

import contextlib
import errno
import io
import os
import sys
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.misc import ForwardMatchField
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.protocols.application.dns.protocol import DNS
from pcapkit.protocols.application.http.protocol import HTTP
from pcapkit.protocols.application.stp.protocol import STP
from pcapkit.protocols.internet.igmp.protocol import IGMP
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
from pcapkit.protocols.misc.raw.protocol import Raw
from pcapkit.utilities import config
from pcapkit.utilities.exceptions import FieldValueError

if TYPE_CHECKING:
    from typing import IO, Any, Callable, ContextManager, Iterator

#: Test tier (#1958): stream semantics and ``sys.maxsize``, which differ by interpreter.
__tier__ = 'ALL'

#: The issue's packet: an IPv4 header whose total length is its 24 octets.
PACKET = bytes.fromhex('450000180000000040ff0000c0000201c0000202') + b'abcd'

#: Octets after the packet, which a read to its length leaves on the stream.
TAIL = b'TAIL!'

#: A message each base peeks at to the ``length`` given, by base.
PEEKED = {
    'HTTP': (HTTP, b'GET / HTTP/1.1\r\n\r\n'),
    'IGMP': (IGMP, b'\x11\x00' + bytes(6)),
    'STP': (STP, b'\x00\x00\x00\x80'),
}  # type: dict[str, tuple[type, bytes]]

#: A message each protocol reads whole before it parses, by protocol.
READ_WHOLE = {
    'DNS': (DNS, bytes.fromhex('123401000001000000000000076578616d706c6503636f6d0000010001')),
    'IEEE802_11': (IEEE802_11, bytes(24)),
}  # type: dict[str, tuple[type, bytes]]


def outcome(call: 'Callable[[], Any]') -> 'tuple[Any, ...]':
    """What a parse gives: the class, octets and info built, or the error raised."""
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        try:
            made = call()
        except Exception as error:  # pylint: disable=broad-except
            return type(error), str(error)
    return type(made), made.data, made.info


def piped(data: 'bytes') -> 'IO[bytes]':
    """The buffered read end of a pipe holding ``data``, its write end closed."""
    read, write = os.pipe()
    os.write(write, data)
    os.close(write)
    return os.fdopen(read, 'rb')


@contextlib.contextmanager
def stored(data: 'bytes') -> 'Iterator[IO[bytes]]':
    """A real file holding ``data``, open to read, and removed on exit."""
    handle, path = tempfile.mkstemp(prefix='pcapkit-4092-')
    try:
        with os.fdopen(handle, 'wb') as file:
            file.write(data)
        with open(path, 'rb') as file:
            yield file
    finally:
        os.remove(path)


def unpacked(field: 'Any', data: 'Any') -> 'tuple[Any, ...]':
    """What ``field`` gives for ``data``: the value, or the error raised."""
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        try:
            return 'value', field.unpack(data, {})
        except Exception as error:  # pylint: disable=broad-except
            return type(error), str(error)


#: Lengths no one read of a file or a pipe takes: it raised :exc:`MemoryError` at ``2 ** 40``, and
#: :exc:`OverflowError` from :data:`sys.maxsize`, where :class:`io.BytesIO` gives what it holds.
FIELD_LENGTHS = (2 ** 40, sys.maxsize, sys.maxsize + 1)

#: A field of each kind sized to a length, by name: the octets given fall short of it.
FIELDS = {
    'BytesField': lambda length: BytesField(length=length),
    'ForwardMatchField': lambda length: ForwardMatchField(BytesField(length=length)),
    'ListField': lambda length: ListField(length=length, item_type=BytesField(length=length)),
}  # type: dict[str, Callable[[int], Any]]

#: A stream of each kind holding the octets given, by kind.
SOURCES = {
    'seekable': io.BytesIO,
    'file': stored,
    'pipe': piped,
}  # type: dict[str, Callable[[bytes], ContextManager[IO[bytes]]]]


class Requests(io.BytesIO):
    """A seekable stream recording the size each read asks for."""

    def __init__(self, data: 'bytes') -> None:
        super().__init__(data)
        self.sizes = []  # type: list[int]

    def read(self, size: 'int | None' = -1, /) -> bytes:
        self.sizes.append(-1 if size is None else size)
        return super().read(size)


class SeekableStreamTests(unittest.TestCase):
    """A seekable stream given a ``length`` past :data:`sys.maxsize` parses as :obj:`bytes` do."""

    def test_ipv4(self) -> None:
        """The issue's reproduction parses as the same octets given as :obj:`bytes`."""
        expected = outcome(lambda: IPv4(PACKET, sys.maxsize + 1))
        self.assertIs(expected[0], IPv4)
        self.assertEqual(outcome(lambda: IPv4(io.BytesIO(PACKET), sys.maxsize + 1)), expected)

    def test_family_peeks(self) -> None:
        """A base peeking to the ``length`` given parses or refuses as :obj:`bytes` do."""
        for name, (base, octets) in PEEKED.items():
            with self.subTest(name):
                self.assertEqual(outcome(lambda: base(io.BytesIO(octets), sys.maxsize + 1)),  # pylint: disable=cell-var-from-loop
                                 outcome(lambda: base(octets, sys.maxsize + 1)))  # pylint: disable=cell-var-from-loop


class UnseekableStreamTests(unittest.TestCase):
    """A pipe given a ``length`` past what one read can take parses as :obj:`bytes` do."""

    def check(self, length: 'int') -> None:
        """IPv4, read ahead as a family member, and Raw, read where it parses, read the pipe through."""
        for klass in (IPv4, Raw):
            expected = outcome(lambda: klass(PACKET, length))  # pylint: disable=cell-var-from-loop
            with self.subTest(klass.__name__), piped(PACKET) as file:
                self.assertEqual(expected[:2], (klass, PACKET))
                self.assertEqual(outcome(lambda: klass(file, length)), expected)  # pylint: disable=cell-var-from-loop

    def test_past_what_one_read_allocates(self) -> None:
        """``2 ** 40`` octets, which one read of a pipe allocates up front."""
        self.check(2 ** 40)

    def test_past_sys_maxsize(self) -> None:
        """A ``length`` past :data:`sys.maxsize`, which no read takes (:issue:`1975`)."""
        self.check(sys.maxsize + 1)


class ReadChunkTests(unittest.TestCase):
    """:data:`~pcapkit.utilities.config.READ_CHUNK` bounds each read, and ``-1`` lifts it."""

    def test_reads_in_chunks(self) -> None:
        """No read asks for more than the chunk, and the stream is read to ``length``."""
        with mock.patch.object(config, 'READ_CHUNK', 5):
            file = Requests(PACKET + TAIL)
            self.assertEqual(outcome(lambda: Raw(file, len(PACKET)))[:2], (Raw, PACKET))
        self.assertLessEqual(max(file.sizes), 5)
        self.assertEqual(file.read(), TAIL)

    def test_no_limit(self) -> None:
        """With no limit, one read asks for all of ``length``, and no more."""
        with mock.patch.object(config, 'READ_CHUNK', -1):
            file = Requests(PACKET + TAIL)
            self.assertEqual(outcome(lambda: Raw(file, len(PACKET)))[:2], (Raw, PACKET))
        self.assertEqual(file.sizes[0], len(PACKET))
        self.assertEqual(file.read(), TAIL)


class TemplateBoundTests(unittest.TestCase):
    """A field sized past what a template holds refuses as a cut does."""

    def test_http(self) -> None:
        """HTTP past ``sys.maxsize``, for :obj:`bytes` and a stream, refuses as at ``10 ** 6``."""
        octets = PEEKED['HTTP'][1]
        for length in (10 ** 6, sys.maxsize + 1):
            message = (f'Field data declares a length of {length} octet(s), '
                       f'but only {len(octets)} octet(s) are available.')
            for name, data in (('bytes', octets), ('stream', io.BytesIO(octets))):
                with self.subTest(name, length=length):
                    self.assertEqual(outcome(lambda: HTTP(data, length)), (FieldValueError, message))  # pylint: disable=cell-var-from-loop


class ReadWholeTests(unittest.TestCase):
    """A protocol reading its octets whole before it parses reads a stream as :obj:`bytes`."""

    def test_streams(self) -> None:
        """A seekable stream and a pipe parse or refuse as :obj:`bytes` do."""
        for name, (klass, octets) in READ_WHOLE.items():
            for length in (2 ** 40, sys.maxsize + 1):
                expected = outcome(lambda: klass(octets, length))  # pylint: disable=cell-var-from-loop
                with self.subTest(name, length=length, stream='seekable'):
                    self.assertEqual(outcome(lambda: klass(io.BytesIO(octets), length)), expected)  # pylint: disable=cell-var-from-loop
                with self.subTest(name, length=length, stream='pipe'), piped(octets) as file:
                    self.assertEqual(outcome(lambda: klass(file, length)), expected)  # pylint: disable=cell-var-from-loop


class FieldReadTests(unittest.TestCase):
    """A field sized past what one read can take reads a stream in steps, as it reads its octets."""

    def test_refused(self) -> None:
        """A bytes field, a forward match on one and a list of them refuse each stream as :obj:`bytes`."""
        for length in FIELD_LENGTHS:
            message = f'Field <bytes> declares a length of {length} octet(s), but only 3 octet(s) are available.'
            for name, make in FIELDS.items():
                self.assertEqual(unpacked(make(length), b'abc'), (FieldValueError, message))
                for kind, source in SOURCES.items():
                    if (name, kind) == ('ListField', 'pipe'):
                        continue  # test_list_of_items_given_a_pipe
                    with self.subTest(name, length=length, stream=kind), source(b'abc') as file:
                        self.assertEqual(unpacked(make(length), file), (FieldValueError, message))

    def test_list_of_octets(self) -> None:
        """A list with no item type gives the octets each stream holds, as :obj:`bytes` do."""
        for length in (10 ** 6, *FIELD_LENGTHS):
            self.assertEqual(unpacked(ListField(length=length), b'abc'), ('value', b'abc'))
            for kind, source in SOURCES.items():
                with self.subTest(kind, length=length), source(b'abc') as file:
                    self.assertEqual(unpacked(ListField(length=length), file), ('value', b'abc'))

    @unittest.skipIf(os.name == 'nt', 'a Windows pipe tells a position it does not keep (#2097)')
    def test_list_of_items_given_a_pipe(self) -> None:
        """A list of items asks a pipe where it is before it reads, which a pipe cannot tell."""
        refusal = (OSError, f'[Errno {errno.ESPIPE}] {os.strerror(errno.ESPIPE)}')
        for length in FIELD_LENGTHS:
            with self.subTest(length=length), piped(b'abc') as file:
                self.assertEqual(unpacked(FIELDS['ListField'](length), file), refusal)


if __name__ == '__main__':
    unittest.main()
