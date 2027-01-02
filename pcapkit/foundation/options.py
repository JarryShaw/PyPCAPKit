# -*- coding: utf-8 -*-
"""Extraction Options
========================

.. module:: pcapkit.foundation.options

:mod:`pcapkit.foundation.options` contains the options classes an
:class:`~pcapkit.foundation.extraction.Extractor` takes: one per feature, each
an immutable :class:`~pcapkit.corekit.infoclass.Info` built from keywords alone.

"""
import io
import sys
from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import Info, info_final
from pcapkit.dumpkit.common import DumpFormat
from pcapkit.foundation.reassembly.reassembly import ReassemblyName
from pcapkit.foundation.traceflow.traceflow import TraceFlowName
from pcapkit.utilities.exceptions import RegistryError

if TYPE_CHECKING:
    from typing import Iterable, Literal, Optional

    from pcapkit.corekit.registry import RegistryName

__all__ = ['DumpOptions', 'ReassemblyOptions', 'TraceFlowOptions', 'StreamOptions']


def _names(kind: 'str', protocols: 'Iterable[str]', members: 'type[RegistryName]') -> 'tuple[str, ...]':
    """Read ``protocols`` as the names an options class enables.

    Arguments:
        kind: the options class, for the error message
        protocols: the names given
        members: the enumeration naming them

    Returns:
        The names, lower-cased, each once, in the order given, each the member of
        ``members`` it names where one does (:issue:`4464`).

    Raises:
        RegistryError: If ``protocols`` is not a list of names.

    """
    # NOTE: a string is iterable, so it is refused by name rather than read as its letters.
    try:
        names = None if isinstance(protocols, (str, bytes)) else tuple(protocols)
    except TypeError:
        names = None
    if names is None or not all(isinstance(name, str) for name in names):
        raise RegistryError(f'{kind}: protocols must be a list of registered names, not {protocols!r}')
    return tuple(dict.fromkeys(members.lookup(name.lower()) for name in names))


@info_final
class DumpOptions(Info):
    """Output settings of an :class:`~pcapkit.foundation.extraction.Extractor`.

    Args:
        fout: output file name, or under ``files`` the directory the files
            go in
        format: output file format, a :class:`~pcapkit.dumpkit.common.DumpFormat`
            member keying :attr:`Extractor.__output__
            <pcapkit.foundation.extraction.Extractor.__output__>`, or the
            :class:`str` it equals
        files: whether each frame is dumped to a file of its own
        extension: whether the format's file extension is appended to
            ``fout`` when it lacks one; not under ``files``

    Raises:
        RegistryError: If ``fout`` is not a :obj:`str`.

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.13.0

       ``format`` is a :class:`~pcapkit.dumpkit.common.DumpFormat` member, and a
       :class:`str` is read as the member it equals (:issue:`4456`). It takes
       ``'jsonl'``, ``'toml'`` and ``'yaml'`` (:issue:`4472`).

    """

    #: Output file name, or the directory under ``files``.
    fout: 'str'
    #: Output file format.
    format: 'DumpFormat | str'
    #: Whether each frame is dumped to a file of its own.
    files: 'bool'
    #: Whether the format's file extension is appended to ``fout``.
    extension: 'bool'

    def __init__(self, *, fout: 'str',  # pylint: disable=super-init-not-called
                 format: 'DumpFormat' = DumpFormat.TREE,  # pylint: disable=redefined-builtin
                 files: 'bool' = False, extension: 'bool' = True) -> 'None':
        if not isinstance(fout, str):
            raise RegistryError(f'DumpOptions: fout must be a file name, not {fout!r}')
        self.__update__(fout=fout, format=DumpFormat.lookup(format), files=files, extension=extension)
        self.__post_init__()


@info_final
class ReassemblyOptions(Info):
    """Reassembly settings of an :class:`~pcapkit.foundation.extraction.Extractor`.

    Args:
        protocols: names of the reassemblers to enable, each a
            :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName`
            member, or the :class:`str` naming one in any case
        strict: whether a datagram not completely reassembled is reported as
            the tuple of its received runs, rather than as one contiguous
            payload
        store: whether reassembled datagrams are stored
        timeout: reassembly timeout in seconds, on the *capture's* own clock;
            :data:`None` selects each protocol's own default -- 60 seconds for
            IPv4 (:rfc:`1122#section-3.3.2`) and IPv6 (:rfc:`8200#section-4.5`),
            120 seconds for UDP FRAG (:rfc:`9868#section-11.4`),
            disabled for TCP, DTLS, SCTP and TLS, which no specification gives a
            deadline (:rfc:`6347#section-4.2.3`, :rfc:`9260#section-6.9`). Pass
            :data:`math.inf` to disable it everywhere

    An :class:`~pcapkit.foundation.extraction.Extractor` given no names turns
    the feature off, as :data:`None` does, and warns that it does.

    Raises:
        RegistryError: If ``protocols`` is not a list of names.

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.13.0

       ``protocols`` takes
       :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` members, and
       a :class:`str` is read as the member it names; one naming none stays a
       :class:`str`, lower-cased (:issue:`4464`).

    """

    #: Names of the reassemblers to enable, lower-cased, each once.
    protocols: 'tuple[ReassemblyName | str, ...]'
    #: Whether an incomplete datagram is reported as its received runs.
    strict: 'bool'
    #: Whether reassembled datagrams are stored.
    store: 'bool'
    #: Reassembly timeout in seconds, or :data:`None` for each protocol's own.
    timeout: 'Optional[float]'

    def __init__(self, *, protocols: 'Iterable[ReassemblyName | str]',  # pylint: disable=super-init-not-called
                 strict: 'bool' = True, store: 'bool' = True, timeout: 'Optional[float]' = None) -> 'None':
        self.__update__(protocols=_names('ReassemblyOptions', protocols, ReassemblyName),
                        strict=strict, store=store, timeout=timeout)
        self.__post_init__()


@info_final
class TraceFlowOptions(Info):
    """Flow tracing settings of an :class:`~pcapkit.foundation.extraction.Extractor`.

    Args:
        protocols: names of the flow tracers to enable, each a
            :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` member,
            or the :class:`str` naming one in any case
        fout: output root path
        format: output file format, a :class:`~pcapkit.dumpkit.common.DumpFormat`
            member, or the :class:`str` it equals
        byteorder: output file byte order
        nanosecond: output nanosecond-resolution file flag
        bidirectional: whether both halves of a conversation are traced as one
            flow; :data:`False` traces a flow per direction
        analyze: whether each traced flow reassembles its application layer,
            so that its ``packet`` can be read. Off by default, because it
            buffers every traced payload -- a cost tracing does not otherwise
            pay. Unavailable on the ``pyshark`` engine, which reports dissected
            fields rather than the octets behind them
        timeout: idle timeout in seconds, measured on the capture's own clock:
            a flow none of whose packets is more recent is finalised, as
            :meth:`TraceFlow.advance
            <pcapkit.foundation.traceflow.traceflow.TraceFlow.advance>` does;
            :data:`None` keeps every flow until the end of the capture

    An :class:`~pcapkit.foundation.extraction.Extractor` given no names turns
    the feature off, as :data:`None` does, and warns that it does.

    Raises:
        RegistryError: If ``protocols`` is not a list of names.

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.10.0

       Takes ``timeout`` (:issue:`2956`).

    .. versionchanged:: 1.13.0

       ``format`` is a :class:`~pcapkit.dumpkit.common.DumpFormat` member, and a
       :class:`str` is read as the member it equals (:issue:`4456`). ``protocols``
       takes :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName`
       members, and a :class:`str` is read as the member it names; one naming none
       stays a :class:`str`, lower-cased (:issue:`4464`). ``format`` takes
       ``'jsonl'``, ``'toml'`` and ``'yaml'`` (:issue:`4472`).

    """

    #: Names of the flow tracers to enable, lower-cased, each once.
    protocols: 'tuple[TraceFlowName | str, ...]'
    #: Output root path.
    fout: 'str'
    #: Output file format.
    format: 'DumpFormat | str'
    #: Output file byte order.
    byteorder: 'Literal["big", "little"]'
    #: Output nanosecond-resolution file flag.
    nanosecond: 'bool'
    #: Whether both halves of a conversation are one flow.
    bidirectional: 'bool'
    #: Whether each traced flow reassembles its application layer.
    analyze: 'bool'
    #: Idle timeout in seconds, on the capture's clock, or :data:`None`.
    #:
    #: .. versionadded:: 1.10.0
    timeout: 'Optional[float]'

    def __init__(self, *, protocols: 'Iterable[TraceFlowName | str]',  # pylint: disable=super-init-not-called
                 fout: 'str' = './tmp', format: 'DumpFormat' = DumpFormat.PCAP,  # pylint: disable=redefined-builtin
                 byteorder: 'Literal["big", "little"]' = sys.byteorder, nanosecond: 'bool' = False,
                 bidirectional: 'bool' = True, analyze: 'bool' = False,
                 timeout: 'Optional[float]' = None) -> 'None':
        self.__update__(protocols=_names('TraceFlowOptions', protocols, TraceFlowName), fout=fout,
                        format=DumpFormat.lookup(format), byteorder=byteorder, nanosecond=nanosecond,
                        bidirectional=bidirectional, analyze=analyze, timeout=timeout)
        self.__post_init__()


@info_final
class StreamOptions(Info):
    """Input stream settings of an :class:`~pcapkit.foundation.extraction.Extractor`.

    The buffer settings apply to an input that cannot seek, such as a pipe,
    which is read through a :class:`~pcapkit.corekit.io.SeekableReader`.

    Args:
        buffer_size: buffer size for reading the input
        buffer_save: whether the buffered input is saved to a file
        buffer_path: path of that file; :data:`None` uses a temporary file,
            deleted when the input is closed
        no_eof: whether to not raise :exc:`EOFError` at the end of the input
            but retry instead, which is what a live capture on a pipe or on
            standard input wants, since a read there blocks until the writer
            produces more or closes. Retrying stops as soon as one retry finds
            nothing new, so an exhausted input finishes rather than spinning;
            on a *seekable* input, where nothing blocks, that means a file still
            being appended to ends at the data present when the extraction
            reached it

    .. versionadded:: 1.7.0

    """

    #: Buffer size for reading the input.
    buffer_size: 'int'
    #: Whether the buffered input is saved to a file.
    buffer_save: 'bool'
    #: Path of that file, or :data:`None` for a temporary one.
    buffer_path: 'Optional[str]'
    #: Whether reaching the end of the input retries rather than stops.
    no_eof: 'bool'

    def __init__(self, *, buffer_size: 'int' = io.DEFAULT_BUFFER_SIZE,  # pylint: disable=super-init-not-called
                 buffer_save: 'bool' = False, buffer_path: 'Optional[str]' = None,
                 no_eof: 'bool' = False) -> 'None':
        self.__update__(buffer_size=buffer_size, buffer_save=buffer_save,
                        buffer_path=buffer_path, no_eof=no_eof)
        self.__post_init__()
