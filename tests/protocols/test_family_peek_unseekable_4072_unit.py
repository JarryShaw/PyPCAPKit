# -*- coding: utf-8 -*-
"""A family base picks its member from a stream that cannot seek without seeking it (#4072).

A base peeks at a packet to pick its member, then seeks back. Every base doing so is
found by walking :attr:`~pcapkit.protocols.protocol.ProtocolBase.__registry__` for the
classes whose parse seeks a seekable stream. Given a pipe, each must parse or refuse
as it does the same octets given as :obj:`bytes`, where it raised a bare
:exc:`OSError`; given a seekable stream at an offset, it must still end where its
peek and its member's read leave it. :class:`LyingPipe` is a pipe whose
``seekable()`` lies, as a Windows one does (#2097).

"""

from __future__ import annotations

import io
import os
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from pcapkit.protocols.protocol import ProtocolBase

if TYPE_CHECKING:
    from typing import IO, Any, Callable

#: Test tier (#1958): exercises stream semantics, which differ by interpreter.
__tier__ = 'ALL'

#: Octets every base peeks at, as #4072 reproduces it.
OCTETS = bytes(64)

#: Octets before the packet, where the seekable stream starts it.
PREFIX = b'pre'

#: Octets after the packet, which a read to its length leaves on the stream.
TAIL = b'TAIL!'


class SeekSpy(io.BytesIO):
    """A seekable stream counting the seeks a parse makes on it."""

    seeks = 0

    def seek(self, offset: 'int', whence: 'int' = io.SEEK_SET) -> 'int':
        self.seeks += 1
        return super().seek(offset, whence)


class LyingPipe(io.RawIOBase):
    """The read end of a pipe, claiming to seek as a Windows pipe does (#2097)."""

    def __init__(self, fd: 'int') -> None:
        super().__init__()
        self._file = os.fdopen(fd, 'rb', buffering=0)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: 'int', whence: 'int' = io.SEEK_SET) -> int:
        return offset if whence == io.SEEK_SET else 0

    def tell(self) -> int:
        return 0

    def fileno(self) -> int:
        return self._file.fileno()

    def readinto(self, buffer: 'bytearray | memoryview') -> int:  # type: ignore[override]
        return self._file.readinto(buffer)  # type: ignore[return-value]

    def close(self) -> None:
        self._file.close()
        super().close()


class ShortReads(io.RawIOBase):
    """A raw stream that cannot seek, reading at most three octets at a time."""

    def __init__(self, data: 'bytes') -> None:
        super().__init__()
        self._file = io.BytesIO(data)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: 'bytearray | memoryview') -> int:  # type: ignore[override]
        chunk = self._file.read(min(len(buffer), 3))
        buffer[:len(chunk)] = chunk
        return len(chunk)


#: Each way to open a pipe's read end.
PIPES = {
    'unbuffered': lambda fd: os.fdopen(fd, 'rb', buffering=0),
    'buffered': lambda fd: os.fdopen(fd, 'rb'),
    'lying': LyingPipe,
}  # type: dict[str, Callable[[int], IO[bytes]]]


def outcome(call: 'Callable[[], Any]') -> 'tuple[Any, ...]':
    """What a parse gives: the class, octets and info built, or the error raised."""
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        try:
            made = call()
        except Exception as error:  # pylint: disable=broad-except
            return type(error), str(error)
    return type(made), made.data, made.info


def peekers() -> 'list[type]':
    """Every registry class whose parse seeks a seekable stream of :data:`OCTETS`."""
    found = []
    for name in sorted(ProtocolBase.__registry__):
        klass = ProtocolBase.get_protocol(name)
        spy = SeekSpy(OCTETS)
        outcome(lambda: klass(spy))  # pylint: disable=cell-var-from-loop
        if spy.seeks and klass not in found:
            found.append(klass)
    return found


def probes(base: 'type') -> 'list[bytes]':
    """Empty octets, :data:`OCTETS`, and those each member of ``base`` builds from defaults."""
    found = [b'', OCTETS]
    for name in sorted(ProtocolBase.__registry__):
        klass = ProtocolBase.get_protocol(name)
        if klass is base or not issubclass(klass, base):
            continue
        made = outcome(klass)
        if len(made) == 3 and made[1] not in found:
            found.append(made[1])
    return found


class FamilyPeekUnseekableTests(unittest.TestCase):
    """Each base given a stream that cannot seek, then one that can, at an offset."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.bases = [(base, probes(base)) for base in peekers()]

    def test_the_walk_finds_the_bases(self) -> None:
        """The registry walk finds bases, and a member's octets parse through one."""
        self.assertTrue(self.bases)
        self.assertTrue(any(len(octets) > 2 for _, octets in self.bases))

    def test_a_pipe_parses_as_its_octets_do(self) -> None:
        """Empty or holding octets, a pipe parses or refuses as :obj:`bytes` do, and is read through."""
        for base, octets in self.bases:
            for data in octets:
                expected = outcome(lambda: base(data))  # pylint: disable=cell-var-from-loop
                for kind, opener in PIPES.items():
                    with self.subTest(base=base.__name__, octets=data[:12], pipe=kind):
                        read, write = os.pipe()
                        os.write(write, data)
                        os.close(write)
                        with opener(read) as file:
                            self.assertEqual(outcome(lambda: base(file)), expected)  # pylint: disable=cell-var-from-loop
                            self.assertEqual(file.read(), b'')

    def test_a_seekable_stream_at_an_offset_parses_as_before(self) -> None:
        """A refusal of the base's peek leaves the stream where it was, and a member's parse past its octets."""
        for base, octets in self.bases:
            for data in octets:
                expected = outcome(lambda: base(data))  # pylint: disable=cell-var-from-loop
                try:
                    base.__new__(base, data)
                except Exception:  # pylint: disable=broad-except
                    end = len(PREFIX)
                else:
                    end = len(PREFIX) + len(data)
                with tempfile.TemporaryFile() as regular:
                    regular.write(PREFIX + data)
                    for kind, file in (('memory', io.BytesIO(PREFIX + data)), ('regular', regular)):
                        with self.subTest(base=base.__name__, octets=data[:12], stream=kind):
                            file.seek(len(PREFIX))
                            self.assertEqual(outcome(lambda: base(file)), expected)  # pylint: disable=cell-var-from-loop
                            self.assertEqual(file.tell(), end)

    def test_a_length_bounds_a_pipe_as_it_does_a_seekable_stream(self) -> None:
        """Given a ``length`` short of the octets, past them or negative, a pipe parses as a seekable stream does.

        Short of the octets or past them, each stream parses as the octets up to
        ``length`` do; negative, a pipe parses as a :class:`io.BytesIO` read to its
        end does.

        """
        for base, octets in self.bases:
            for data in octets[1:]:
                for length in (len(data) - 1, len(data) + 3, -1):
                    if length < 0:
                        expected = outcome(lambda: base(io.BytesIO(data), length))  # pylint: disable=cell-var-from-loop
                    else:
                        expected = outcome(lambda: base(data[:length], length))  # pylint: disable=cell-var-from-loop
                    for kind, opener in (*PIPES.items(), ('memory', io.BytesIO)):
                        with self.subTest(base=base.__name__, octets=data[:12], length=length, stream=kind):
                            with (io.BytesIO(data) if kind == 'memory' else piped(data, opener)) as file:
                                self.assertEqual(outcome(lambda: base(file, length)), expected)  # pylint: disable=cell-var-from-loop

    def test_a_pipe_parse_keeps_no_octets_read_ahead(self) -> None:
        """The member a pipe parses holds no :attr:`~pcapkit.protocols.protocol.ProtocolBase.__read_ahead__` of its own."""
        for base, octets in self.bases:
            for data in octets:
                with self.subTest(base=base.__name__, octets=data[:12]), piped(data, PIPES['unbuffered']) as file:
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        try:
                            made = base(file)
                        except Exception:  # pylint: disable=broad-except
                            continue
                    self.assertNotIn('__read_ahead__', made.__dict__)

    def test_a_raw_stream_reading_short_is_read_to_its_length(self) -> None:
        """A raw stream that reads a few octets at a time parses as its octets do."""
        for base, octets in self.bases:
            for data in octets:
                expected = outcome(lambda: base(data, len(data)))  # pylint: disable=cell-var-from-loop
                with self.subTest(base=base.__name__, octets=data[:12]):
                    self.assertEqual(outcome(lambda: base(ShortReads(data), len(data))), expected)  # pylint: disable=cell-var-from-loop

    def test_a_stream_read_to_length_leaves_what_follows_unread(self) -> None:
        """A raw stream reading short, or a pipe, given the octets' length parses as they do and leaves the rest."""
        for base, octets in self.bases:
            for data in octets:
                if len(data) <= 3:
                    continue
                expected = outcome(lambda: base(data, len(data)))  # pylint: disable=cell-var-from-loop
                for kind, opener in (('short', None), *PIPES.items()):
                    with self.subTest(base=base.__name__, octets=data[:12], stream=kind):
                        stream = ShortReads(data + TAIL) if opener is None else piped(data + TAIL, opener)
                        with stream as file:
                            self.assertEqual(outcome(lambda: base(file, len(data))), expected)  # pylint: disable=cell-var-from-loop
                            self.assertEqual(file.read(), TAIL)

    def test_an_empty_non_blocking_pipe_refuses_as_an_empty_one_does(self) -> None:
        """A non-blocking pipe with nothing to read yet parses or refuses as empty octets do."""
        for base, _ in self.bases:
            for length in (None, 8):
                expected = outcome(lambda: base(b'', length))  # pylint: disable=cell-var-from-loop
                read, write = os.pipe()
                os.set_blocking(read, False)
                with self.subTest(base=base.__name__, length=length), os.fdopen(read, 'rb', buffering=0) as file:
                    self.assertEqual(outcome(lambda: base(file, length)), expected)  # pylint: disable=cell-var-from-loop
                os.close(write)

    def test_ospf_rip_and_tali_peek_within_length(self) -> None:
        """OSPF, RIP and TALI read no version past ``length``, so each stream refuses as the octets do."""
        lengths = {'OSPF': range(1), 'RIP': range(2), 'TALI': range(10)}
        for base, octets in self.bases:
            if base.__name__ not in lengths:
                continue
            for data in octets[1:]:
                for length in lengths[base.__name__]:
                    expected = outcome(lambda: base(data, length))  # pylint: disable=cell-var-from-loop
                    for kind, opener in (('unbuffered', PIPES['unbuffered']), ('memory', io.BytesIO)):
                        with self.subTest(base=base.__name__, octets=data[:12], length=length, stream=kind):
                            self.assertEqual(expected[0].__name__, 'ProtocolError')
                            with (io.BytesIO(data) if kind == 'memory' else piped(data, opener)) as file:
                                self.assertEqual(outcome(lambda: base(file, length)), expected)  # pylint: disable=cell-var-from-loop


def piped(data: 'bytes', opener: 'Callable[[int], IO[bytes]]') -> 'IO[bytes]':
    """The read end of a pipe holding ``data``, its write end closed."""
    read, write = os.pipe()
    os.write(write, data)
    os.close(write)
    return opener(read)


if __name__ == '__main__':
    unittest.main()
