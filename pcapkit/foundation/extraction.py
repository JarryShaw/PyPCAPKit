# -*- coding: utf-8 -*-
# pylint: disable=import-outside-toplevel,fixme
# mypy: disable-error-code=dict-item
"""Extractor for PCAP Files
==============================

.. module:: pcapkit.foundation.extraction

:mod:`pcapkit.foundation.extraction` contains
:class:`~pcapkit.foundation.extraction.Extractor`, which reads the frames of a
capture file through an engine, and optionally reassembles, traces and dumps
them.

"""
import collections
import collections.abc
import functools
import importlib
import inspect
import io
import os
import sys
import types
import weakref
from typing import TYPE_CHECKING, Generic, TypeVar, cast

from dictdumper.dumper import Dumper

from pcapkit.corekit.context import ContextRegistry
from pcapkit.corekit.infoclass import Info
from pcapkit.corekit.io import PeekableStream, SeekableReader, can_seek
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.registry import restore_shipped, restore_shipped_dumper, same_entry
from pcapkit.dumpkit.common import DumpFormat, make_dumper, writer_kwargs
from pcapkit.foundation.engines import _pcap_backend
from pcapkit.foundation.engines.engine import Engine, EngineBase, ExtractorEngine
from pcapkit.foundation.engines.pcap import PCAP as PCAP_Engine
from pcapkit.foundation.engines.pcapng import PCAPNG as PCAPNG_Engine
from pcapkit.foundation.options import (DumpOptions, ReassemblyOptions, StreamOptions,
                                        TraceFlowOptions)
from pcapkit.foundation.reassembly import ReassemblyManager
from pcapkit.foundation.reassembly.data import ReassemblyData
from pcapkit.foundation.reassembly.reassembly import Reassembly, ReassemblyBase, ReassemblyName
from pcapkit.foundation.traceflow import TraceFlowManager
from pcapkit.foundation.traceflow.data import TraceFlowData
from pcapkit.foundation.traceflow.traceflow import TraceFlow, TraceFlowBase, TraceFlowName
from pcapkit.protocols.protocol import Layer, ProtocolBase, ProtocolName, _layer_names
from pcapkit.utilities.exceptions import (CallableError, EndianError, FileNotFound, FormatError,
                                          IterableError, RegistryError, UnsupportedCall, stacklevel)
from pcapkit.utilities.logging import get_logger
from pcapkit.utilities.warnings import (AttributeWarning, EngineWarning, ExtractionWarning,
                                        FormatWarning, RegistryWarning, warn)

if TYPE_CHECKING:
    from io import BufferedReader
    from types import ModuleType, TracebackType
    from typing import (IO, Any, Callable, DefaultDict, Iterable, Literal, Mapping, Optional, Tuple,
                        Type, Union)

    from dpkt.dpkt import Packet as DPKTPacket
    from pcapfile.structs import pcap_packet as PCAPFilePacket
    from pyshark.packet.packet import Packet as PySharkPacket
    from scapy.packet import Packet as ScapyPacket

    from pcapkit.corekit.context import ProtocolContext
    from pcapkit.protocols.misc.pcap.frame.protocol import Frame
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

    # NOTE: the PyPCAP and PCAP_CT engines dissect nothing, so their packet is the
    # ``(timestamp, bytes)`` pair ``pcap.pcap`` yields; one member covers both.
    Packet = Union[Frame, PCAPNG, ScapyPacket, DPKTPacket, PySharkPacket,
                   PCAPFilePacket, Tuple[float, bytes]]

    Protocols = Union[ProtocolName, ProtocolBase, Type[ProtocolBase]]
    # NOTE: every caller discards the result, so any two-argument callback is
    # accepted, e.g. ``lambda e, f: sys.stdout.write(str(f))``.
    VerboseHandler = Callable[['Extractor', Packet], Any]

__all__ = ['Extractor']

#: logging.Logger: Module-level logger, a child of the package-wide
#: :data:`pcapkit.utilities.logging.logger`.
logger = get_logger(__name__)

_P = TypeVar('_P')


#: Engines whose library opens the input by *path*,
#: :attr:`Extractor._ifnm <pcapkit.foundation.extraction.Extractor._ifnm>`, rather than reading
#: :attr:`Extractor._ifile <pcapkit.foundation.extraction.Extractor._ifile>`, so they cannot take an
#: unnamed stream.
_PATH_ENGINES = frozenset({ExtractorEngine.SCAPY, ExtractorEngine.PYSHARK, ExtractorEngine.PYPCAP,
                           ExtractorEngine.PCAP_CT})


def _release_input(ifile: 'IO[bytes]') -> 'None':
    """Close an input stream from a finaliser, if it is still open.

    The one close both backstops of :issue:`606` perform --
    :meth:`Extractor.__del__ <pcapkit.foundation.extraction.Extractor.__del__>`
    and the :class:`weakref.finalize` held in
    :attr:`Extractor._finalizer <pcapkit.foundation.extraction.Extractor._finalizer>`.
    It takes the stream rather than the extractor, so that a finaliser built on
    it holds no reference that would keep the extractor alive; deciding whether
    the stream is the extractor's to close is the caller's business, cf.
    :meth:`Extractor._owns_input <pcapkit.foundation.extraction.Extractor._owns_input>`.

    Args:
        ifile: The stream to close.

    Note:
        A finaliser must not raise, so the close is guarded: that is what a close
        during interpreter shutdown can fail at.

    """
    try:
        if not ifile.closed:
            ifile.close()
    except (OSError, ValueError):  # pragma: no cover
        # Nothing useful can be reported from a finaliser, and raising here
        # would only produce an "Exception ignored in __del__" on stderr.
        pass


def _registry_key(kind: 'str', name: 'str') -> 'str':
    """The key a name is stored and looked up under in a name-keyed registry.

    The one key rule of :attr:`Extractor.__engine__
    <pcapkit.foundation.extraction.Extractor.__engine__>`,
    :attr:`Extractor.__reassembly__
    <pcapkit.foundation.extraction.Extractor.__reassembly__>` and
    :attr:`Extractor.__traceflow__
    <pcapkit.foundation.extraction.Extractor.__traceflow__>`, shared by their
    registrars and :meth:`Extractor.make_reassembly
    <pcapkit.foundation.extraction.Extractor.make_reassembly>`, so a name is
    reachable however it was cased (:issue:`2879`).

    Arguments:
        kind: entry kind, for the error message
        name: the name given

    Returns:
        ``name``, lower-cased.

    Raises:
        RegistryError: If ``name`` is not a :obj:`str`.

    """
    if not isinstance(name, str):
        raise RegistryError(f'{kind} name must be a str, not {name!r}')
    return name.lower()


class Extractor(Generic[_P]):
    """Extractor for PCAP files.

    Notes:
        For supported engines, please refer to
        :meth:`~pcapkit.foundation.extraction.Extractor.run`.

    .. versionchanged:: 1.1.1.post2

       ``strict`` is renamed ``reasm_strict``, with no alias, and
       ``reasm_store`` is inserted after it, so a positional argument from
       ``trace`` onwards moves one place along.

    .. versionchanged:: 1.5.0

       ``layer`` and ``protocol`` stop the dissection where they say, which
       1.4.x ignored (:issue:`356`). A stream given as ``fin`` is left open:
       only a file the extractor opened itself is closed (:issue:`610`).
       ``reasm_timeout``, ``trace_bidirectional`` and ``trace_analyse`` are
       inserted among the positional parameters and ``context`` is appended,
       so a positional argument after ``reasm_store`` has to move to a
       keyword. Flows are traced bidirectionally by default. :attr:`engine`
       is typed :class:`~pcapkit.foundation.engines.engine.EngineBase`, the
       base every engine derives from (:issue:`1022`). A callback given as
       ``verbose`` is called on every engine, where the third-party engines
       replaced it with their own printer (:issue:`1874`).

    .. versionchanged:: 1.6.0

       ``dtls`` is inserted after ``tcp``, so a positional argument from
       ``buffer_size`` onwards moves one place along.

    .. versionchanged:: 1.7.0

       Every parameter after ``fin`` is keyword-only, and the output,
       reassembly, flow tracing and input settings are grouped into ``dump``,
       ``reassembly``, ``traceflow`` and ``stream``, taking
       :class:`~pcapkit.foundation.options.DumpOptions`,
       :class:`~pcapkit.foundation.options.ReassemblyOptions`,
       :class:`~pcapkit.foundation.options.TraceFlowOptions` and
       :class:`~pcapkit.foundation.options.StreamOptions`. ``reassembly``
       and ``traceflow`` also take a list of registered names, so any registered
       reassembler can be enabled, and each enabled one is fed every frame's
       timestamp (:issue:`2814`). Every enabled flow tracer is made and fed,
       where TCP's alone was (:issue:`2843`). ``nofile``, ``fout``, ``format``,
       ``extension``, ``files``, ``ip``, ``ipv4``, ``ipv6``, ``tcp``,
       ``dtls``, the ``reasm_*``, ``trace_*`` and ``buffer_*`` parameters and
       ``no_eof`` are removed with no alias. No report is written without
       ``dump``, ``fin`` is opened as named, with no ``.pcap`` appended, and an
       unknown ``layer`` raises (:issue:`2836`).

    .. versionremoved:: 1.7.0

       ``trace``, renamed :attr:`traceflow` with no alias (:issue:`2836`).

    """
    if TYPE_CHECKING:
        #: Input file name.
        _ifnm: 'str'
        #: Output file name.
        _ofnm: 'Optional[str]'
        #: Output file extension, bare, i.e. without the leading ``.`` --
        #: ``'json'``, not ``'.json'``. Normalised by
        #: :meth:`~pcapkit.foundation.extraction.Extractor.make_name`, whose
        #: docstring is the contract; the engines compose a per-frame filename
        #: as ``f'{name}.{ext._fext}'`` and supply the dot themselves.
        _fext: 'Optional[str]'

        #: Auto extract flag. It indicates if the extraction process should
        #: continue automatically until the EOF is reached.
        _flag_a: 'bool'
        #: Store data flag. It indicates if the extracted frames should be
        #: stored in memory.
        _flag_d: 'bool'
        #: EOF flag. It indicates if the EOF is reached.
        _flag_e: 'bool'
        #: Split file flag, i.e. dump each frame into different files.
        _flag_f: 'bool'
        #: No output file flag, set when ``dump`` is :data:`None`.
        _flag_q: 'bool'
        #: Output opened flag. It indicates if :meth:`~pcapkit.foundation.extraction.Extractor._open_output`
        #: has replaced the writer class in :attr:`_ofile` with the writer.
        _flag_o: 'bool'
        #: Reassembly flag. It indicates if datagram reassembly is enabled.
        #: Every engine reads it to decide whether to feed
        #: :attr:`~pcapkit.foundation.extraction.Extractor._reasm`, and the
        #: engines that cannot reassemble clear it on startup.
        _flag_r: 'bool'
        #: Trace flag. It indicates if flow tracing is enabled. Every engine
        #: reads it to decide whether to feed
        #: :attr:`~pcapkit.foundation.extraction.Extractor._trace`, and clears it
        #: on startup once it has dropped every enabled flow tracer.
        _flag_t: 'bool'
        #: Verbose flag. It indicates if verbose output is enabled, whether by
        #: ``verbose=True`` or by a callback, which
        #: :attr:`~pcapkit.foundation.extraction.Extractor._vfunc_default`
        #: tells apart.
        _flag_v: 'bool'
        #: No EOF flag, which ``stream`` sets from
        #: :attr:`StreamOptions.no_eof <pcapkit.foundation.options.StreamOptions.no_eof>`.
        #: It is useful when the input is a live capture on a pipe or on standard
        #: input, where reaching the end of what has arrived so far does not mean
        #: the capture is over: the extraction retries instead of stopping. It
        #: retries only while the input is still producing, though -- see
        #: :meth:`~pcapkit.foundation.extraction.Extractor._note_eof_progress` for
        #: the rule and for what it narrows, without which an exhausted stream
        #: spins forever (:issue:`620`).
        _flag_n: 'bool'
        #: Input filename flag. It indicates if the input file is a file
        #: name or a binary IO object. For the latter, we should not close
        #: the file object after extraction.
        _flag_s: 'bool'

        #: Verbose callback function.
        _vfunc: 'VerboseHandler'
        #: Default verbose printer flag. It is set only by ``verbose=True``,
        #: which asks for the default output, and an engine whose frames are
        #: not PyPCAPKit's own replaces
        #: :attr:`~pcapkit.foundation.extraction.Extractor._vfunc` with its own
        #: printer only when it is set. A callback given as ``verbose`` leaves
        #: it unset, so every engine keeps that callback (:issue:`1874`).
        _vfunc_default: 'bool'

        #: Frame number.
        _frnum: 'int'
        #: Frame records.
        _frame: 'list[Packet]'

        #: The enabled reassemblers, each fed every frame. An engine drops one it
        #: has no adapter for at startup.
        _reasm: 'ReassemblyManager'
        #: The enabled flow tracers, each fed every frame. An engine drops one it
        #: has no adapter for at startup.
        _trace: 'TraceFlowManager'

        #: Extract til protocol, as given; :obj:`None` sets no stop.
        _exptl: 'Optional[Protocols | str]'
        #: Extract til layer, the name given lower-cased; :obj:`None` sets no stop.
        _exlyr: 'Optional[str]'
        #: Caller supplied parsing context, cf. :mod:`pcapkit.corekit.context`.
        _exctx: 'ContextRegistry'
        #: Extraction engine name, a member where one names it (:issue:`4368`).
        _exnam: 'ExtractorEngine | str'
        #: Extraction engine instance.
        _exeng: 'EngineBase[_P]'
        #: The pcap backend probe, shared by engine selection and the engine's
        #: constructor so that an extraction probes once (:issue:`2113`).
        _exprb: '_pcap_backend.Memo'

        #: Input file object.
        _ifile: 'BufferedReader'
        #: Backstop that closes :attr:`_ifile` when the extractor is collected
        #: before :meth:`_cleanup` has run, registered only when the stream is
        #: this class's own to close (:issue:`1997`), else :data:`None`.
        #: :meth:`__del__` alone is not enough, as GraalPy never calls it; a
        #: :class:`weakref.finalize` runs there and on CPython alike.
        _finalizer: 'Optional[weakref.finalize]'
        #: Output writer. It holds the writer class until :meth:`_open_output`
        #: replaces it with the writer, or under split mode with a factory, so
        #: the engines call it as whichever it holds then.
        _ofile: 'Any'

        #: Position of the input stream at the previous end of stream, or
        #: :data:`None` before the first one. Comparing it against the position
        #: at the next end of stream is what tells a live capture that has paused
        #: -- retry, more may arrive -- from one that is finished, which is the
        #: termination condition for ``no_eof`` (:issue:`620`).
        _eof_mark: 'Optional[int]'

        #: Magic number.
        _magic: 'bytes'
        #: Output format.
        _offmt: 'DumpFormat | str'

    #: List of potential PCAP file extensions.
    PCAP_EXT = ['.pcap', '.cap', '.pcapng']

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Format dumper mapping for writing output files, keyed by
    #: :class:`~pcapkit.dumpkit.common.DumpFormat` member. Each value pairs the dumper,
    #: as a module descriptor or a :class:`dictdumper.dumper.Dumper` subclass, with
    #: the file extension of its format.
    #:
    #: .. versionchanged:: 1.13.0
    #:
    #:    Keyed by :class:`~pcapkit.dumpkit.common.DumpFormat` member, where it was
    #:    keyed by :class:`str` (:issue:`4456`), and holds ``jsonl``, ``toml`` and
    #:    ``yaml`` (:issue:`4472`).
    __output__ = collections.defaultdict(
        lambda: (ModuleDescriptor('pcapkit.dumpkit', 'NotImplementedIO'), None),
        {
            DumpFormat.PCAP: (ModuleDescriptor('pcapkit.dumpkit', 'PCAPIO'), '.pcap'),
            DumpFormat.CAP: (ModuleDescriptor('pcapkit.dumpkit', 'PCAPIO'), '.pcap'),
            DumpFormat.PCAPNG: (ModuleDescriptor('pcapkit.dumpkit', 'PCAPNGIO'), '.pcapng'),
            DumpFormat.PLIST: (ModuleDescriptor('dictdumper', 'PLIST'), '.plist'),
            DumpFormat.XML: (ModuleDescriptor('dictdumper', 'PLIST'), '.plist'),
            DumpFormat.JSON: (ModuleDescriptor('dictdumper', 'JSON'), '.json'),
            DumpFormat.TREE: (ModuleDescriptor('dictdumper', 'Tree'), '.txt'),
            DumpFormat.TEXT: (ModuleDescriptor('dictdumper', 'Tree'), '.txt'),
            DumpFormat.TXT: (ModuleDescriptor('dictdumper', 'Tree'), '.txt'),
            DumpFormat.JSONL: (ModuleDescriptor('dictdumper', 'JSONL'), '.jsonl'),
            DumpFormat.TOML: (ModuleDescriptor('dictdumper', 'TOML'), '.toml'),
            DumpFormat.YAML: (ModuleDescriptor('dictdumper', 'YAML'), '.yaml'),
        },
    )  # type: DefaultDict[DumpFormat | str, tuple[ModuleDescriptor[Dumper] | Type[Dumper], str | None]]

    #: Engine mapping for extracting frames, keyed by
    #: :class:`~pcapkit.foundation.engines.engine.ExtractorEngine` member, the
    #: lower-cased name ``engine`` is looked up by. The values should be a module
    #: descriptor or an :class:`~pcapkit.foundation.engines.engine.EngineBase`
    #: subclass: every built-in derives from the base directly, and the public
    #: ``register_engine`` additionally admits only
    #: :class:`~pcapkit.foundation.engines.engine.Engine` subclasses.
    #:
    #: .. versionchanged:: 1.13.0
    #:
    #:    Keyed by :class:`~pcapkit.foundation.engines.engine.ExtractorEngine`
    #:    member, where it was keyed by :class:`str` (:issue:`4368`).
    __engine__ = {
        ExtractorEngine.SCAPY: ModuleDescriptor('pcapkit.foundation.engines.scapy', 'Scapy'),
        ExtractorEngine.DPKT: ModuleDescriptor('pcapkit.foundation.engines.dpkt', 'DPKT'),
        ExtractorEngine.PYSHARK: ModuleDescriptor('pcapkit.foundation.engines.pyshark', 'PyShark'),
        ExtractorEngine.PYPCAP: ModuleDescriptor('pcapkit.foundation.engines.pypcap', 'PyPCAP'),
        # NOTE: ``pcap-ct`` installs the same ``pcap`` module as ``pypcap`` but is an independent
        # project; ``PCAP_CT.__engine_module__`` explains how ``import_test`` tells them apart.
        ExtractorEngine.PCAP_CT: ModuleDescriptor('pcapkit.foundation.engines.pcap_ct', 'PCAP_CT'),
        ExtractorEngine.PYPCAPFILE: ModuleDescriptor('pcapkit.foundation.engines.pypcapfile', 'PyPCAPFile'),
    }  # type: dict[ExtractorEngine | str, ModuleDescriptor[EngineBase] | Type[EngineBase]]

    #: Reassembly support mapping for extracting frames, keyed by
    #: :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` member, the
    #: lower-cased protocol name every lookup reads. The values should be a module
    #: descriptor or a :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase`
    #: subclass: no built-in derives from
    #: :class:`~pcapkit.foundation.reassembly.reassembly.Reassembly`, and the public
    #: ``register_reassembly`` additionally admits only
    #: :class:`~pcapkit.foundation.reassembly.reassembly.Reassembly` subclasses.
    #:
    #: .. versionchanged:: 1.13.0
    #:
    #:    Keyed by :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName`
    #:    member, where it was keyed by :class:`str` (:issue:`4464`).
    __reassembly__ = {
        ReassemblyName.IPV4: ModuleDescriptor('pcapkit.foundation.reassembly.ipv4.reassembly', 'IPv4'),
        ReassemblyName.IPV6: ModuleDescriptor('pcapkit.foundation.reassembly.ipv6.reassembly', 'IPv6'),
        ReassemblyName.TCP: ModuleDescriptor('pcapkit.foundation.reassembly.tcp.reassembly', 'TCP'),
        ReassemblyName.DTLS: ModuleDescriptor('pcapkit.foundation.reassembly.dtls.reassembly', 'DTLS'),
        ReassemblyName.SCTP: ModuleDescriptor('pcapkit.foundation.reassembly.sctp.reassembly', 'SCTP'),
        ReassemblyName.TLS: ModuleDescriptor('pcapkit.foundation.reassembly.tls.reassembly', 'TLS'),
        ReassemblyName.UDP: ModuleDescriptor('pcapkit.foundation.reassembly.udp.reassembly', 'UDP'),
    }  # type: dict[ReassemblyName | str, ModuleDescriptor[ReassemblyBase] | Type[ReassemblyBase]]

    #: Flow tracing support mapping for extracting frames, keyed by
    #: :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` member, the
    #: lower-cased protocol name every lookup reads. The values should be a module
    #: descriptor or a :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowBase`
    #: subclass: every built-in derives from the base directly, and the public
    #: ``register_traceflow`` additionally admits only
    #: :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow` subclasses.
    #:
    #: .. versionchanged:: 1.13.0
    #:
    #:    Keyed by :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName`
    #:    member, where it was keyed by :class:`str` (:issue:`4464`).
    __traceflow__ = {
        TraceFlowName.TCP: ModuleDescriptor('pcapkit.foundation.traceflow.tcp.traceflow', 'TCP'),
        TraceFlowName.UDP: ModuleDescriptor('pcapkit.foundation.traceflow.udp.traceflow', 'UDP'),
        TraceFlowName.IP: ModuleDescriptor('pcapkit.foundation.traceflow.ip.traceflow', 'IP'),
        TraceFlowName.SCTP: ModuleDescriptor('pcapkit.foundation.traceflow.sctp.traceflow', 'SCTP'),
    }  # type: dict[TraceFlowName | str, ModuleDescriptor[TraceFlowBase] | Type[TraceFlowBase]]

    # Read-only copies of the registries as shipped. A public registrar
    # handed the built-in a name shipped with restores this entry, so an
    # override can be undone (#1363).
    _shipped_output = types.MappingProxyType(dict(__output__))
    _shipped_engine = types.MappingProxyType(dict(__engine__))
    _shipped_reassembly = types.MappingProxyType(dict(__reassembly__))
    _shipped_traceflow = types.MappingProxyType(dict(__traceflow__))

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def length(self) -> 'int':
        """Frame number (of current extracted frame or all)."""
        return self._frnum

    @property
    def format(self) -> 'DumpFormat | str':
        """Format of output file, the :class:`~pcapkit.dumpkit.common.DumpFormat` member
        that names it, or the :class:`str` it is where none does.

        Raises:
            UnsupportedCall: If :attr:`self._flag_q <pcapkit.foundation.extraction.Extractor._flag_q>`
                is set as :data:`True`, as no ``dump`` was given.

        .. versionchanged:: 1.13.0

           A :class:`~pcapkit.dumpkit.common.DumpFormat` member, where it was the
           :class:`str` it equals (:issue:`4456`).

        """
        if self._flag_q:
            raise UnsupportedCall("'Extractor(dump=None)' object has no attribute 'format'")
        return DumpFormat.lookup(self._offmt)

    @property
    def input(self) -> 'str':
        """Name of input PCAP file.

        For a binary IO object without a :obj:`str` ``name``, a placeholder
        naming its type, e.g. ``<BytesIO>``.

        """
        return self._ifnm

    @property
    def output(self) -> 'str':
        """Name of output file.

        Raises:
            UnsupportedCall: If :attr:`self._flag_q <pcapkit.foundation.extraction.Extractor._flag_q>`
                is set as :data:`True`, as no ``dump`` was given.

        """
        if self._flag_q:
            raise UnsupportedCall("'Extractor(dump=None)' object has no attribute 'output'")
        return cast('str', self._ofnm)

    @property
    def frame(self) -> 'tuple[Packet, ...]':
        """Extracted frames.

        Raises:
            UnsupportedCall: If :attr:`self._flag_d <pcapkit.foundation.extraction.Extractor._flag_d>`
                is :data:`False`, as storing frame data is disabled.

        """
        if self._flag_d:
            return tuple(self._frame)
        raise UnsupportedCall("'Extractor(store=False)' object has no attribute 'frame'")

    @property
    def reassembly(self) -> 'ReassemblyData':
        """Frame record for reassembly.

        * ``ipv4`` -- tuple of IPv4 payload fragment (:term:`reasm.ipv4.datagram`)
        * ``ipv6`` -- tuple of IPv6 payload fragment (:term:`reasm.ipv6.datagram`)
        * ``tcp`` -- tuple of TCP payload fragment (:term:`reasm.tcp.datagram`)
        * ``dtls`` -- tuple of DTLS handshake message (:term:`reasm.dtls.datagram`)
        * ``sctp`` -- tuple of SCTP user message (:term:`reasm.sctp.datagram`)
        * ``tls`` -- tuple of TLS record (:term:`reasm.tls.datagram`)
        * ``udp`` -- tuple of UDP datagram reassembled from FRAG fragments
          (:term:`reasm.udp.datagram`)

        Each is :data:`None` when its reassembly is disabled, and every other
        enabled reassembler adds the tuple of its datagrams, under the name it is
        registered by.

        Raises:
            UnsupportedCall: If :attr:`self._flag_r <pcapkit.foundation.extraction.Extractor._flag_r>`
                is :data:`False`, as reassembly is disabled.

        .. versionchanged:: 1.1.1

           Raises :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` when
           reassembly is disabled, where 1.1.0 built the record regardless.

        .. versionchanged:: 1.7.0

           Carries every enabled reassembler, not only the built-ins
           (:issue:`2814`).

        """
        if self._flag_r:
            return ReassemblyData(**{name: tuple(reasm.datagram) for (name, reasm) in self._reasm.items()})
        raise UnsupportedCall("'Extractor(reassembly=None)' object has no attribute 'reassembly'")

    @property
    def traceflow(self) -> 'TraceFlowData':
        """Index table for traced flow.

        * ``tcp`` -- tuple of TCP flows (:term:`trace.tcp.index`)
        * ``udp`` -- tuple of UDP flows (:term:`trace.udp.index`)
        * ``ip`` -- tuple of IP conversations (:term:`trace.ip.index`)
        * ``sctp`` -- tuple of SCTP associations (:term:`trace.sctp.index`)

        Each is :data:`None` when its flow tracing is disabled, and every other
        enabled flow tracer adds the tuple of its flows, under the name it is
        registered by.

        Raises:
            UnsupportedCall: If :attr:`self._flag_t <pcapkit.foundation.extraction.Extractor._flag_t>`
                is :data:`False`, as flow tracing is disabled.

        .. versionchanged:: 1.1.1

           Raises :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` when
           flow tracing is disabled, where 1.1.0 built the record regardless.

        .. versionadded:: 1.7.0

           Renamed from ``trace``, with no alias, to match ``traceflow`` and
           :attr:`reassembly` (:issue:`2836`). Carries every enabled flow
           tracer, not only TCP's (:issue:`2843`).

        """
        if self._flag_t:
            return TraceFlowData(**{name: tuple(tracer.index) for (name, tracer) in self._trace.items()})
        raise UnsupportedCall("'Extractor(traceflow=None)' object has no attribute 'traceflow'")

    @property
    def engine(self) -> 'EngineBase[_P]':
        """PCAP extraction engine."""
        return self._exeng

    @property
    def magic_number(self) -> 'bytes':
        """Magic number of input PCAP file."""
        return self._magic

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def register_dumper(cls, format: 'str', dumper: 'ModuleDescriptor[Dumper] | Type[Dumper]', ext: 'str') -> 'None':
        r"""Register a new dumper class.

        Notes:
            The fully qualified class name of the new dumper class
            should be ``{dumper.module}.{dumper.name}``.

            The overwrite guard fires only when the incumbent dumper differs
            from the replacement, so re-registering the exact same object is
            a silent no-op rather than a warning about nothing displaced --
            the identity guard of the code-keyed registrars (:issue:`718`,
            :issue:`739`). ``__output__``
            maps each format to a ``(dumper, ext)`` pair, so the identity
            check compares the incumbent *dumper* (index ``0``), not the
            pair -- a re-registration that only changes ``ext`` is still
            identity-equal on the dumper and stays silent, since the dumper
            is what "the same object" means here, not the pair as a whole.
            ``__output__`` is also a :class:`collections.defaultdict`,
            unlike the engine, reassembly and flow tracing registries;
            :meth:`dict.get` does not invoke
            the default factory the way ``cls.__output__[format]`` would, so
            it stays non-inserting here as well.

            The dumper ``format`` shipped with, as its descriptor or as the
            class it names, restores the shipped entry rather than storing
            the class, so an override can be undone and the deferred import
            is kept (:issue:`1363`, :issue:`1364`).

        Arguments:
            format: format name
            dumper: module descriptor or a :class:`dictdumper.dumper.Dumper` subclass
            ext: file extension

        Raises:
            RegistryError: If ``dumper`` is not a class, or not a
                :class:`dictdumper.dumper.Dumper` subclass, such as
                :class:`~pcapkit.dumpkit.common.Dumper`.

        Warns:
            RegistryWarning: If a different dumper is already registered for
                ``format``; it is overwritten.

        .. versionchanged:: 1.3.0

           ``dumper``, a module descriptor or a class, replaces the ``module``
           and ``class_`` name pair, with no alias.

        .. versionchanged:: 1.13.0

           A new ``format`` adds a :class:`~pcapkit.dumpkit.common.DumpFormat`
           member, which keys its entry (:issue:`4456`).

        """
        shipped = cls._shipped_output.get(format)
        if isinstance(dumper, ModuleDescriptor) and (shipped is None or dumper != shipped[0]):
            dumper = dumper.klass
        if shipped is not None and same_entry(shipped[0], dumper):
            restore_shipped_dumper(cls.__output__, format, shipped, ext)
            return
        if not isinstance(dumper, type):
            raise RegistryError(f'dumper must be a class, not {dumper!r}')
        if not issubclass(dumper, Dumper):
            raise RegistryError(f'dumper must be a Dumper subclass, not {dumper!r}')
        incumbent_entry = cls.__output__.get(format)
        incumbent = incumbent_entry[0] if incumbent_entry is not None else None
        if incumbent is not None and incumbent is not dumper:
            warn(f'dumper {format} already registered, overwriting', RegistryWarning)
        cls.__output__[DumpFormat.extend(format)] = (dumper, ext)

    @classmethod
    def register_engine(cls, name: 'str', engine: 'ModuleDescriptor[Engine] | Type[Engine]') -> 'None':
        r"""Register a new extraction engine.

        Notes:
            The fully qualified class name of the new extraction engine
            should be ``{engine.module}.{engine.name}``.

            The overwrite guard fires only when the incumbent differs from
            the replacement, so re-registering the exact same object is a
            silent no-op rather than a warning about nothing displaced --
            the identity guard of the code-keyed registrars (:issue:`718`,
            :issue:`739`).

            The one built-in admitted is the engine ``name`` shipped with, as
            its descriptor or as the class it names: it restores the shipped
            entry, so an override can be undone (:issue:`1363`).

        Arguments:
            name: engine name, lower-cased, as :meth:`__init__` looks up
                ``engine``
            engine: module descriptor or an :class:`~pcapkit.foundation.engines.engine.Engine`
                subclass; a class deriving only from
                :class:`~pcapkit.foundation.engines.engine.EngineBase` is refused, as
                that is the base for pcapkit's own engines, which the library
                registers itself (:issue:`1016`), unless it is the
                engine ``name`` shipped with

        Raises:
            RegistryError: If ``name`` is not a :obj:`str`, or ``engine`` is not
                a class, or not an
                :class:`~pcapkit.foundation.engines.engine.Engine` subclass.

        Warns:
            RegistryWarning: If a different class is already registered under
                ``name``; it is overwritten.

        .. versionchanged:: 1.3.0

           ``engine``, a module descriptor or a class, replaces the ``module``
           and ``class_`` name pair, with no alias, and the engine name it
           took as ``engine`` is ``name``.

        .. versionchanged:: 1.7.0

           ``name`` is lower-cased, so a mixed-case name reaches the entry
           ``engine`` looks up (:issue:`2879`).

        .. versionchanged:: 1.13.0

           A new ``name`` adds an
           :class:`~pcapkit.foundation.engines.engine.ExtractorEngine` member,
           which keys its entry (:issue:`4368`).

        """
        name = _registry_key('engine', name)
        # The shipped built-in is matched before the descriptor is resolved, so
        # restoring an optional engine does not import it (#1363).
        shipped = cls._shipped_engine.get(name)
        if isinstance(engine, ModuleDescriptor) and engine != shipped:
            engine = engine.klass
        if shipped is not None and same_entry(shipped, engine):
            restore_shipped(cls.__engine__, name, shipped, 'engine')
            return
        if not isinstance(engine, type):
            raise RegistryError(f'engine must be a class, not {engine!r}')
        # NOTE: the public door admits ``Engine`` subclasses only, not bare ``EngineBase``, which
        # lacks the ``engine=`` hook (#513, #1016); a shipped built-in is restored above (#1363).
        if not issubclass(engine, Engine):
            raise RegistryError(f'engine must be an Engine subclass, not {engine!r}')
        cls._register_internal_engine(name, engine)

    @classmethod
    def register_reassembly(cls, protocol: 'str', reassembly: 'ModuleDescriptor[Reassembly] | Type[Reassembly]') -> 'None':
        r"""Register a new reassembly engine.

        Notes:
            The fully qualified class name of the new reassembly engine
            should be ``{reassembly.module}.{reassembly.name}``.

            The overwrite guard fires only when the incumbent differs from
            the replacement, so re-registering the exact same object is a
            silent no-op rather than a warning about nothing displaced --
            the identity guard of the code-keyed registrars (:issue:`718`,
            :issue:`739`).

            The one built-in admitted is the class ``protocol`` shipped with,
            as its descriptor or as the class it names: it restores the
            shipped entry, so an override can be undone (:issue:`1363`).

        Arguments:
            protocol: protocol name, lower-cased, as :meth:`make_reassembly`
                and :class:`~pcapkit.foundation.options.ReassemblyOptions` look
                it up
            reassembly: module descriptor or a
                :class:`~pcapkit.foundation.reassembly.reassembly.Reassembly` subclass; a class deriving
                only from :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase` is refused, as
                that is the base for pcapkit's own classes, which the library registers
                itself (:issue:`1016`), unless it is the class
                ``protocol`` shipped with

        Raises:
            RegistryError: If ``protocol`` is not a :obj:`str`, or ``reassembly``
                is not a class, or not a
                :class:`~pcapkit.foundation.reassembly.reassembly.Reassembly` subclass.

        Warns:
            RegistryWarning: If a different class is already registered under
                ``protocol``; it is overwritten.

        .. versionchanged:: 1.3.0

           ``reassembly``, a module descriptor or a class, replaces the
           ``module`` and ``class_`` name pair, with no alias.

        .. versionchanged:: 1.7.0

           ``protocol`` is lower-cased, so a mixed-case name reaches the entry
           every lookup reads (:issue:`2879`).

        .. versionchanged:: 1.13.0

           A new ``protocol`` adds a
           :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` member,
           which keys its entry (:issue:`4464`).

        """
        protocol = _registry_key('reassembly', protocol)
        shipped = cls._shipped_reassembly.get(protocol)
        if isinstance(reassembly, ModuleDescriptor) and reassembly != shipped:
            reassembly = reassembly.klass
        if shipped is not None and same_entry(shipped, reassembly):
            restore_shipped(cls.__reassembly__, ReassemblyName.lookup(protocol), shipped, 'reassembly')
            return
        if not isinstance(reassembly, type):
            raise RegistryError(f'reassembly must be a class, not {reassembly!r}')
        # NOTE: ``Reassembly`` rather than ``ReassemblyBase``, as in :meth:`register_engine`
        # (#1016); built-ins go through :meth:`_register_internal_reassembly` (#1363).
        if not issubclass(reassembly, Reassembly):
            raise RegistryError(f'reassembly must be a Reassembly subclass, not {reassembly!r}')
        cls._register_internal_reassembly(protocol, reassembly)

    @classmethod
    def make_reassembly(cls, protocol: 'ReassemblyName | str', *, strict: 'bool' = True, store: 'bool' = True,
                        timeout: 'Optional[float]' = None) -> 'ReassemblyBase':
        """Make the reassembly registered under a protocol name.

        Every caller reaches a reassembler through this:
        :class:`~pcapkit.foundation.extraction.Extractor` for each one it
        enables, and :func:`~pcapkit.interface.core.reassemble`.

        Arguments:
            protocol: protocol name, a
                :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName`
                member, or the :class:`str` naming one in any case
            strict: if set strict flag for reassembly
            store: if store reassembled datagrams
            timeout: reassembly timeout in seconds, on the capture's own clock;
                :data:`None` selects the protocol's own default. A reassembly
                class registered with no ``timeout`` in its constructor is made
                without one

        Returns:
            The reassembly instance.

        Raises:
            FormatError: If no reassembly is registered under ``protocol``.
            RegistryError: If ``protocol`` is not a :obj:`str`.

        .. versionadded:: 1.7.0

        .. versionchanged:: 1.13.0

           ``protocol`` takes a
           :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` member,
           and a :class:`str` is read as the member it names (:issue:`4464`).

        """
        name = _registry_key('reassembly', protocol)
        reasm_cls = cls.__reassembly__.get(name)
        if reasm_cls is None:
            raise FormatError(f'unsupported reassembly protocol: {protocol!r}')
        if isinstance(reasm_cls, ModuleDescriptor):
            reasm_cls = reasm_cls.klass
            cls.__reassembly__[name] = reasm_cls  # update mapping upon import

        params = inspect.signature(reasm_cls.__init__).parameters.values()
        options = {'strict': strict, 'store': store}  # type: dict[str, Any]
        if any(param.name == 'timeout' or param.kind is param.VAR_KEYWORD for param in params):
            options['timeout'] = timeout
        return reasm_cls(**options)

    @classmethod
    def register_traceflow(cls, protocol: 'str', traceflow: 'ModuleDescriptor[TraceFlow] | Type[TraceFlow]') -> 'None':
        r"""Register a new flow tracing engine.

        Notes:
            The fully qualified class name of the new flow tracing engine
            should be ``{traceflow.module}.{traceflow.name}``.

            The overwrite guard fires only when the incumbent differs from
            the replacement, so re-registering the exact same object is a
            silent no-op rather than a warning about nothing displaced --
            the identity guard of the code-keyed registrars (:issue:`718`,
            :issue:`739`).

            The one built-in admitted is the class ``protocol`` shipped with,
            as its descriptor or as the class it names: it restores the
            shipped entry, so an override can be undone (:issue:`1363`).

        Arguments:
            protocol: protocol name, lower-cased, as
                :class:`~pcapkit.foundation.options.TraceFlowOptions` looks it up
            traceflow: module descriptor or a
                :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow` subclass; a class deriving
                only from :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowBase` is refused, as
                that is the base for pcapkit's own classes, which the library registers
                itself (:issue:`1016`), unless it is the class
                ``protocol`` shipped with

        Raises:
            RegistryError: If ``protocol`` is not a :obj:`str`, or ``traceflow``
                is not a class, or not a
                :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow` subclass.

        Warns:
            RegistryWarning: If a different class is already registered under
                ``protocol``; it is overwritten.

        .. versionchanged:: 1.3.0

           ``traceflow``, a module descriptor or a class, replaces the
           ``module`` and ``class_`` name pair, with no alias.

        .. versionchanged:: 1.7.0

           ``protocol`` is lower-cased, so a mixed-case name reaches the entry
           every lookup reads (:issue:`2879`).

        .. versionchanged:: 1.13.0

           A new ``protocol`` adds a
           :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` member,
           which keys its entry (:issue:`4464`).

        """
        protocol = _registry_key('traceflow', protocol)
        shipped = cls._shipped_traceflow.get(protocol)
        if isinstance(traceflow, ModuleDescriptor) and traceflow != shipped:
            traceflow = traceflow.klass
        if shipped is not None and same_entry(shipped, traceflow):
            restore_shipped(cls.__traceflow__, TraceFlowName.lookup(protocol), shipped, 'traceflow')
            return
        if not isinstance(traceflow, type):
            raise RegistryError(f'traceflow must be a class, not {traceflow!r}')
        # NOTE: ``TraceFlow`` rather than ``TraceFlowBase``, as in :meth:`register_engine`
        # (#1016); built-ins go through :meth:`_register_internal_traceflow` (#1363).
        if not issubclass(traceflow, TraceFlow):
            raise RegistryError(f'traceflow must be a TraceFlow subclass, not {traceflow!r}')
        cls._register_internal_traceflow(protocol, traceflow)

    @classmethod
    def make_traceflow(cls, protocol: 'TraceFlowName | str', *, fout: 'str' = './tmp',
                       format: 'DumpFormat' = DumpFormat.PCAP,  # pylint: disable=redefined-builtin
                       byteorder: 'Literal["little", "big"]' = sys.byteorder,
                       nanosecond: 'bool' = False, bidirectional: 'bool' = True,
                       analyze: 'bool' = False, timeout: 'Optional[float]' = None) -> 'TraceFlowBase':
        """Make the flow tracer registered under a protocol name.

        Every caller reaches a flow tracer through this:
        :class:`~pcapkit.foundation.extraction.Extractor` for each one it
        enables, and :func:`~pcapkit.interface.core.trace`. Its keywords are
        those of :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow`.

        Arguments:
            protocol: protocol name, a
                :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` member,
                or the :class:`str` naming one in any case
            fout: output root path, made if missing
            format: output format, a :class:`~pcapkit.dumpkit.common.DumpFormat`
                member, or the :class:`str` it equals
            byteorder: output file byte order
            nanosecond: output nanosecond-resolution file flag
            bidirectional: whether both halves of a conversation are traced as
                one flow
            analyze: whether each traced flow reassembles its application layer
            timeout: idle timeout in seconds, on the capture's clock; :data:`None`
                keeps every flow until the end of the capture

        Returns:
            The flow tracer instance.

        Raises:
            FormatError: If no flow tracer is registered under ``protocol``.
            RegistryError: If ``protocol`` is not a :obj:`str`.
            FieldValueError: If ``timeout`` is negative, NaN, or no real number of
                seconds.

        .. versionadded:: 1.7.0

        .. versionchanged:: 1.10.0

           Takes ``timeout`` (:issue:`2956`).

        .. versionchanged:: 1.13.0

           ``format`` is a :class:`~pcapkit.dumpkit.common.DumpFormat` member, and a
           :class:`str` is read as the member it equals (:issue:`4456`). ``protocol``
           takes a :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` member,
           and a :class:`str` is read as the member it names (:issue:`4464`).

        """
        trace_cls = cls._traceflow_class(protocol)
        return trace_cls(fout=fout, format=format, byteorder=byteorder, nanosecond=nanosecond,
                         bidirectional=bidirectional, analyze=analyze, timeout=timeout)

    def run(self) -> 'None':  # pylint: disable=inconsistent-return-statements
        """Start extraction.

        We use :meth:`~pcapkit.foundation.extraction.Extractor.import_test` to check if
        a certain engine is available or not. For supported engines, each engine has
        different driver method:

        * Default drivers:

          - PCAP Format: :class:`pcapkit.foundation.engines.pcap.PCAP`
          - PCAP-NG Format: :class:`pcapkit.foundation.engines.pcapng.PCAPNG`

        * DPKT driver: :class:`pcapkit.foundation.engines.dpkt.DPKT`
        * Scapy driver: :class:`pcapkit.foundation.engines.scapy.Scapy`
        * PyShark driver: :class:`pcapkit.foundation.engines.pyshark.PyShark`
        * PyPCAP driver: :class:`pcapkit.foundation.engines.pypcap.PyPCAP`
        * pcap-ct driver: :class:`pcapkit.foundation.engines.pcap_ct.PCAP_CT`
        * PyPCAPFile driver: :class:`pcapkit.foundation.engines.pypcapfile.PyPCAPFile`

        Note:
            An unavailable engine is not reported here: :meth:`__init__` settles
            the engine, and warns about it, before calling this method.

        Raises:
            FormatError: If the selected engine cannot read the input's format --
                for the :term:`default engine`, if it is neither PCAP nor PCAP-NG -- or if
                the built-in PCAP-NG engine reads a PCAP-NG input to PCAP output.

        :rtype: None
        """
        eng = self._select_engine()
        if eng is not None:
            logger.debug('using engine %s (%s)', eng.name, eng.module)
            with self._exprb:
                self._exeng = eng(self)
            self._exeng.run()
            self._open_output()

            # start iteration
            self.record_frames()
            return

        if self._magic in PCAP_Engine.MAGIC_NUMBER:
            logger.debug('magic number %r identifies a PCAP file', self._magic)
            self._exeng = cast('EngineBase[_P]', PCAP_Engine(self))
        elif self._magic in PCAPNG_Engine.MAGIC_NUMBER:
            logger.debug('magic number %r identifies a PCAP-NG file', self._magic)
            self._exeng = cast('EngineBase[_P]', PCAPNG_Engine(self))
        else:
            raise FormatError(f'unknown file format: {self._magic!r}')

        # start engine
        self._exeng.run()
        self._open_output()

        # start iteration
        self.record_frames()

    @staticmethod
    def import_test(engine: 'str', *, name: 'Optional[str]' = None) -> 'Optional[ModuleType]':
        """Test import for extraction engine.

        Args:
            engine: Extraction engine module name.
            name: Extraction engine display name.

        Warns:
            pcapkit.utilities.warnings.EngineWarning: If the engine module is not installed.

        Returns:
            If succeeded, returns the module; otherwise, returns :data:`None`.

        """
        try:
            module = importlib.import_module(engine)
        except ImportError:
            module = None
            logger.debug('engine module %r is not importable', engine)
            label = f'{name} (`{engine}`)' if name else engine
            warn(f'engine {label} is not installed; '
                 'using default engine instead', EngineWarning, stacklevel=stacklevel())
        return module

    @classmethod
    def make_name(cls, fin: 'str | IO[bytes]', dump: 'Optional[DumpOptions]' = None
                  ) -> 'tuple[str, Optional[str], Optional[DumpFormat | str], Optional[str], bool]':
        """Generate input and output filenames.

        The method will perform following processing:

        1. take ``fin`` as the input filename, as given, and test that the file
           exists; for a binary IO object, use its ``name``, or a placeholder
           such as ``<BytesIO>`` if it has no :obj:`str` one;
        2. if ``dump`` is :data:`None`, skip the following processing;
        3. look up the output file extension registered for ``dump.format``;
           should none be registered, then it raises
           :exc:`~pcapkit.utilities.exceptions.FormatError`;
        4. create the parent directory of ``dump.fout``, and with ``dump.files``
           the ``dump.fout`` directory itself;
        5. append the format's file extension to ``dump.fout`` if it lacks one,
           ``dump.extension`` is :data:`True` and ``dump.files`` is not.

        And the method returns the generated input and output filenames as follows:

        0. input filename
        1. output filename / directory name, or :data:`None` without ``dump``
        2. output format, or :data:`None` without ``dump``
        3. output file extension, bare, i.e. **without** the leading ``.``, so
           that a caller composing a per-frame filename writes
           ``f'{name}.{ext}'``; :data:`None` without ``dump``
        4. if split each frame into different files

        Args:
            fin: Input filename or a binary IO object.
            dump: Output settings; :data:`None` writes no output.

        Returns:
            Generated input and output filenames.

        Raises:
            FileNotFound: If input file does not exist.
            FormatError: If no file extension is registered for ``dump.format``.

        .. versionchanged:: 1.7.0

           ``dump`` replaces ``fout``, ``fmt``, ``extension``, ``files`` and
           ``nofile``, and ``fin`` is taken as given, with no ``.pcap``
           appended (:issue:`2836`).

        """
        if isinstance(fin, str):
            ifnm = fin
            if not os.path.isfile(ifnm):
                raise FileNotFound(2, 'No such file or directory', ifnm)
        else:
            # NOTE: a binary IO object need not have a ``str`` ``name`` (#1506); it is only a label
            # here, so fall back to a ``<BytesIO>``-style one, after Python's own ``<stdin>``.
            name = getattr(fin, 'name', None)
            ifnm = name if isinstance(name, str) else f'<{type(fin).__name__}>'

        if dump is None:
            return ifnm, None, None, None, False

        fout, fmt, files = dump.fout, dump.format, dump.files
        # NOTE: ``__output__`` is a defaultdict; subscripting would insert an
        # unknown format into the registry before the error below is raised.
        entry = cls.__output__.get(fmt)
        registered = entry[1] if entry is not None else None
        if registered is None:
            raise FormatError(f'unknown output format: {fmt!r}')

        # NOTE: registered extensions carry the leading dot but the value returned is bare, so
        # strip it once here; per-frame names otherwise read ``Frame 1..json`` (#358).
        ext = registered.removeprefix('.')

        if (parent := os.path.split(fout)[0]):
            os.makedirs(parent, exist_ok=True)

        if files:
            ofnm = fout
            os.makedirs(ofnm, exist_ok=True)
        elif dump.extension:
            # NOTE: The dot belongs to the separator here, not to ``ext``.
            ofnm = fout if os.path.splitext(fout)[1] == f'.{ext}' else f'{fout}.{ext}'
        else:
            ofnm = fout

        return ifnm, ofnm, fmt, ext, files

    def record_header(self) -> 'EngineBase[_P]':
        """Read global header.

        The method parses the global header with the matching built-in engine --
        :class:`~pcapkit.foundation.engines.pcap.PCAP` for a PCAP file, or
        :class:`~pcapkit.foundation.engines.pcapng.PCAPNG` for the first section
        header block of a PCAP-NG file -- rewinds the input to its start, and
        returns that engine, which holds the parsed header.

        Unless output is disabled, the engine also dumps the parsed header, under
        the name of ``Global Header`` for PCAP and ``Section Header 1`` for
        PCAP-NG, and sets :attr:`self._offmt <Extractor._offmt>` to the output
        format.

        This is the shared global-header step of the third-party engines --
        :class:`~pcapkit.foundation.engines.dpkt.DPKT`,
        :class:`~pcapkit.foundation.engines.scapy.Scapy` and
        :class:`~pcapkit.foundation.engines.pyshark.PyShark` -- which call it at
        setup, so their output opens with the header record dumped above and
        :attr:`format` is set even for a capture with no frames.

        Raises:
            FormatError: If the input is neither a PCAP nor a PCAP-NG file.

        """
        # pylint: disable=attribute-defined-outside-init,protected-access
        if self._magic in PCAP_Engine.MAGIC_NUMBER:
            engine = PCAP_Engine(self)
            engine.run()

            self._ifile.seek(0, os.SEEK_SET)
            return engine  # type: ignore[return-value]

        if self._magic in PCAPNG_Engine.MAGIC_NUMBER:
            engine = PCAPNG_Engine(self)  # type: ignore[assignment]
            engine.run()

            self._ifile.seek(0, os.SEEK_SET)
            return engine  # type: ignore[return-value]

        raise FormatError(f'unknown file format: {self._magic!r}')

    def record_frames(self) -> 'None':
        """Read packet frames.

        The method calls :meth:`self._exeng.read_frame <pcapkit.foundation.engines.engine.EngineBase.read_frame>`
        to parse each frame from the input PCAP file; and
        performs cleanup by calling :meth:`self._exeng.close <pcapkit.foundation.engines.engine.EngineBase.close>`
        upon completion of the parsing process.

        Notes:
            Under non-auto mode, i.e. :attr:`self._flag_a <Extractor._flag_a>` is
            :data:`False`, the method performs no action.

        """
        if self._flag_a:
            logger.debug('reading frames from %s', self._ifnm)
            while True:
                try:
                    self._exeng.read_frame()
                except (EOFError, StopIteration):
                    warn('EOF reached', ExtractionWarning, stacklevel=stacklevel())

                    # ``no_eof`` retries -- but only while the input is still
                    # producing, or an exhausted stream spins here forever (#620).
                    if self._flag_n and self._note_eof_progress():
                        continue

                    # quit when EOF
                    break
                except KeyboardInterrupt:
                    logger.debug('interrupted after %d frame(s)', self._frnum)
                    self._cleanup()
                    raise

            logger.debug('read %d frame(s) from %s', self._frnum, self._ifnm)
            self._cleanup()

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, fin: 'str | IO[bytes]', *,
                 dump: 'Optional[DumpOptions]' = None,
                 engine: 'ExtractorEngine' = ExtractorEngine.DEFAULT,
                 layer: 'Optional[Layer | Type[ProtocolBase]]' = None,
                 protocol: 'Protocols | str | None' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 reassembly: 'ReassemblyOptions | Iterable[ReassemblyName | str] | None' = None,
                 traceflow: 'TraceFlowOptions | Iterable[TraceFlowName | str] | None' = None,
                 stream: 'Optional[StreamOptions]' = None,
                 auto: 'bool' = True, store: 'bool' = True,
                 verbose: 'bool | VerboseHandler' = False) -> 'None':
        """Initialise PCAP Reader.

        Args:
            fin: file name to be read, as named, or a binary IO object
            dump: output settings; :data:`None` writes no output
            engine: extraction engine to be used, a
                :class:`~pcapkit.foundation.engines.engine.ExtractorEngine` member,
                or the :class:`str` it equals in any case
            layer: extract til which layer, a
                :class:`~pcapkit.protocols.protocol.Layer` member or the :class:`str`
                naming one in any case, ``'none'`` for no limit, or a protocol class,
                whose :attr:`~pcapkit.protocols.protocol.ProtocolBase.__layer__`
                names it
            protocol: extract til which protocol, a
                :class:`~pcapkit.protocols.protocol.ProtocolName` member, a
                :class:`str` naming a protocol in any case, such as the alias
                ``'HTTP/2'``, or a protocol class or instance
            context: caller supplied parsing context for protocols that need
                information not carried on the wire, keyed by protocol index
                ID -- cf. :mod:`pcapkit.corekit.context`. Accepts a
                :class:`~pcapkit.corekit.context.ContextRegistry`, a single
                :class:`~pcapkit.corekit.context.ProtocolContext`, a mapping,
                or any iterable of contexts. Like ``layer`` and ``protocol``,
                the channel is honoured by the :term:`default engine`, whose PCAP
                and PCAP-NG readers parse with :mod:`pcapkit`'s own protocol
                implementations, in its frames and in the payloads IP and TCP
                reassembly, and TCP, UDP and SCTP flow tracing's ``analyze``, rebuild from them;
                the third party engines ignore it.
            reassembly: reassembly settings, or the names of the reassemblers to
                enable with their defaults, each a
                :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName`
                member or the :class:`str` naming one in any case; :data:`None`, or
                no names, reassembles nothing
            traceflow: flow tracing settings, or the names of the flow tracers
                to enable with their defaults, each a
                :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName`
                member or the :class:`str` naming one in any case; :data:`None`, or
                no names, traces nothing
            stream: input stream settings; :data:`None` takes their defaults
            auto: if automatically run till EOF
            store: if store extracted packet info
            verbose: a :obj:`bool` value or a function takes the :class:`Extractor`
                instance and current parsed frame (depends on engine selected) as
                parameters to print verbose output information

        Warns:
            pcapkit.utilities.warnings.FormatWarning: Warns under the following circumstances:

                * If using PCAP or PCAP-NG output for flow tracing while the
                  extraction engine is PyShark or PyPCAPFile.
                * If using PCAP or PCAP-NG output while the extraction engine is a
                  third-party one, i.e. DPKT, Scapy, PyShark, PyPCAP, pcap-ct or PyPCAPFile.
                * If output file format is not supported.

                In each case the engine is the one that will actually run: a
                requested engine that is unavailable falls back to the default
                engine first, which supports both.

            pcapkit.utilities.warnings.EngineWarning: If the requested extraction
                engine is not available: its dependency is not installed, its
                :meth:`~pcapkit.foundation.engines.engine.EngineBase.unsupported_reason`
                rules it out, or the supplied engine is unknown.
            pcapkit.utilities.warnings.AttributeWarning: If ``reassembly`` or
                ``traceflow`` names nothing, which turns it off; or if
                ``traceflow`` asks for
                :attr:`~pcapkit.foundation.options.TraceFlowOptions.analyze`
                while the extraction engine is PyShark; or if the engine has no
                adapter for an enabled reassembler or flow tracer, which it drops.

        Raises:
            FileNotFound: If ``fin`` names a file that does not exist.
            UnsupportedCall: If ``fin`` is a stream without a :obj:`str` ``name``
                and the engine that will run -- Scapy, PyShark, PyPCAP or
                pcap-ct -- opens its input by path.
            FormatError: If ``layer`` names no layer, ``reassembly`` or
                ``traceflow`` names a protocol with no registered reassembler or
                flow tracer, or ``traceflow`` names a format with no dumper.
            RegistryError: If ``engine`` is not a name, or ``dump``,
                ``reassembly``, ``traceflow`` or ``stream`` is neither
                :data:`None` nor its options class, nor, for ``reassembly`` and
                ``traceflow``, a list of names.
            EndianError: If ``traceflow`` names a byte order other than ``'big'``
                and ``'little'``.

        .. versionchanged:: 1.13.0

           ``engine`` is an :class:`~pcapkit.foundation.engines.engine.ExtractorEngine`
           member, and a :class:`str` is read as the member it equals (:issue:`4368`).

           ``layer`` is a :class:`~pcapkit.protocols.protocol.Layer` member, and a
           :class:`str` is read as the member it names, as is ``dump``'s format
           (:issue:`4456`). A layer a protocol class added is taken. ``protocol`` is
           typed as a :class:`~pcapkit.protocols.protocol.ProtocolName` member or a
           :class:`str`, an alias included. Both stops reach the protocols as given,
           a layer lower-cased.

           ``reassembly`` and ``traceflow`` take
           :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` and
           :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` members, and
           a :class:`str` is read as the member it names (:issue:`4464`).

        """
        dump_opts = self._options('dump', dump, DumpOptions)
        reasm_opts = self._options('reassembly', reassembly, ReassemblyOptions)
        trace_opts = self._options('traceflow', traceflow, TraceFlowOptions)
        stream_opts = self._options('stream', stream, StreamOptions) or StreamOptions()

        # NOTE: no names mean the feature is off, as ``None`` does (#2834).
        if reasm_opts is not None and not reasm_opts.protocols:
            warn("'Extractor(reassembly=...)' names no reassembler; treated as off, "
                 'as reassembly=None', AttributeWarning, stacklevel=stacklevel())
            reasm_opts = None
        if trace_opts is not None and not trace_opts.protocols:
            warn("'Extractor(traceflow=...)' names no flow tracer; treated as off, "
                 'as traceflow=None', AttributeWarning, stacklevel=stacklevel())
            trace_opts = None

        if not isinstance(engine, str):
            raise RegistryError(f"'Extractor(engine={engine!r})': expected an engine name")

        # NOTE: names and the tracer's settings are checked before anything is opened or created.
        for name in reasm_opts.protocols if reasm_opts is not None else ():
            if name not in self.__reassembly__:
                raise FormatError(f'unsupported reassembly protocol: {name!r}')
        for name in trace_opts.protocols if trace_opts is not None else ():
            if name not in self.__traceflow__:
                raise FormatError(f'unsupported flow tracing protocol: {name!r}')
        if trace_opts is not None:
            self._check_trace(trace_opts)

        if isinstance(layer, type) and issubclass(layer, ProtocolBase):
            layer = layer.__layer__
        # NOTE: ``'none'``, in any case, and an empty name set no limit, as :data:`None` does.
        stop = None if layer is None or (isinstance(layer, str) and layer.lower() in ('', 'none')) \
            else Layer.lookup(layer)
        if stop is not None and not isinstance(stop, Layer):
            raise FormatError(f'unknown layer: {layer!r}; expected one of '
                              f'{", ".join(map(repr, (*_layer_names(), "none")))}')

        # NOTE: settled first, since the format and trace checks depend on which
        # engine *runs*: an unavailable one falls back to the default engine.
        self._exnam = ExtractorEngine.lookup(engine)  # extract using engine
        self._select_engine()

        # NOTE: these engines' adapters hand the writer a plain :obj:`dict` with no record
        # header, so the PCAP and PCAP-NG writers have nothing to write; the tracer gets the same fix below.
        if (dump_opts is not None
                and self._exnam in (ExtractorEngine.DPKT, ExtractorEngine.SCAPY, ExtractorEngine.PYSHARK,
                                    ExtractorEngine.PYPCAP, ExtractorEngine.PCAP_CT, ExtractorEngine.PYPCAPFILE)
                and dump_opts.format in (DumpFormat.PCAP, DumpFormat.CAP, DumpFormat.PCAPNG)):
            warn(f"'Extractor(engine={self._exnam})' does not support output format "
                 f"{str(dump_opts.format)!r}; using 'json' instead", FormatWarning, stacklevel=stacklevel())
            dump_opts = DumpOptions(fout=dump_opts.fout, format=DumpFormat.JSON, files=dump_opts.files,
                                    extension=dump_opts.extension)

        # NOTE: these engines open ``_ifnm`` as a path, so a stream without a ``str`` name would
        # be opened as a file named ``<BytesIO>`` (#1506); refuse before anything runs.
        if (self._exnam in _PATH_ENGINES and not isinstance(fin, str)
                and not isinstance(getattr(fin, 'name', None), str)):
            raise UnsupportedCall(f"'Extractor(engine={self._exnam})' requires a file on disk, "
                                  f'but the {type(fin).__name__} given as fin has no name; '
                                  'the engine opens savefiles by name and cannot read an '
                                  'in-memory stream')

        ifnm, ofnm, fmt, oext, files = self.make_name(fin, dump_opts)

        self._ifnm = ifnm  # input file name
        self._ofnm = ofnm  # output file name
        self._fext = oext  # output file extension

        self._flag_a = auto                       # auto extract flag
        self._flag_d = store                      # store data flag
        self._flag_e = False                      # EOF flag
        self._flag_f = files                      # split file flag
        self._flag_q = dump_opts is None          # no output flag
        self._flag_o = False                      # output opened flag
        self._flag_r = reasm_opts is not None     # reassembly flag
        self._flag_t = trace_opts is not None     # trace flag
        self._flag_v = False                      # verbose flag
        self._flag_s = isinstance(fin, str)       # input filename flag
        self._flag_n = stream_opts.no_eof         # no EOF flag
        self._eof_mark = None                     # stream position at the last EOF

        # verbose callback function
        if isinstance(verbose, bool):
            self._flag_v = verbose
            self._vfunc_default = verbose
            if verbose:
                # NOTE: ``verbose=True`` and ``-v`` ask for user-facing output, so this stays on
                # ``print`` rather than logging; only PCAP and PCAPNG keep this callback.
                self._vfunc = lambda e, f: print(
                    f'Frame {e._frnum:>3d}: {cast("Frame | PCAPNG", f).protochain}'  # pylint: disable=protected-access
                )
            else:
                self._vfunc = lambda e, f: None
        else:
            self._flag_v = True
            self._vfunc_default = False
            self._vfunc = verbose

        self._frnum = 0   # frame number
        self._frame = []  # frame record

        # NOTE: #4456: both stops are kept as given, since a protocol matches them in any
        # case and the engines' warnings show them.
        self._exptl = protocol or None                                     # extract til protocol
        self._exlyr = None if stop is None else cast('str', layer).lower()  # extract til layer
        self._exctx = ContextRegistry.make(context)           # caller supplied context

        reasm_objs = {}  # type: dict[str, ReassemblyBase]
        if reasm_opts is not None:
            for name in reasm_opts.protocols:
                logger.debug('%s reassembly enabled', name)
                reasm_objs[name] = self.make_reassembly(name, strict=reasm_opts.strict, store=reasm_opts.store,
                                                        timeout=reasm_opts.timeout)
        self._reasm = ReassemblyManager(reasm_objs)

        trace_objs = {}  # type: dict[str, TraceFlowBase]
        if trace_opts is not None:
            trace_format = trace_opts.format
            trace_analyze = trace_opts.analyze

            # NOTE: these adapters report plain :obj:`dict` frames no PCAP or PCAP-NG dumper can serialise
            # (#406); DPKT and Scapy build frame records (#1507).
            if self._exnam in (ExtractorEngine.PYSHARK, ExtractorEngine.PYPCAPFILE) \
                    and trace_format in (DumpFormat.PCAP, DumpFormat.CAP, DumpFormat.PCAPNG):
                warn(f"'Extractor(engine={self._exnam})' does not support flow tracing format "
                     f"{str(trace_format)!r}; using 'json' instead", FormatWarning, stacklevel=stacklevel())
                trace_format = DumpFormat.JSON

            # NOTE: PyShark hands the tracer fields, not octets, so there is no payload to
            # reassemble; refuse rather than return an empty answer that looks real.
            if trace_analyze and self._exnam == ExtractorEngine.PYSHARK:
                warn(f"'Extractor(engine={self._exnam})' does not expose packet payloads; "
                     'so TraceFlowOptions(analyze=True) will be ignored', AttributeWarning,
                     stacklevel=stacklevel())
                trace_analyze = False

            for name in trace_opts.protocols:
                logger.debug('%s flow tracing enabled', name)
                trace_objs[name] = self.make_traceflow(name, fout=trace_opts.fout, format=trace_format,
                                                       byteorder=trace_opts.byteorder,
                                                       nanosecond=trace_opts.nanosecond,
                                                       bidirectional=trace_opts.bidirectional,
                                                       analyze=trace_analyze, timeout=trace_opts.timeout)
        self._trace = TraceFlowManager(trace_objs)

        if self._flag_s:
            logger.debug('opening input file %s', ifnm)
            self._ifile = open(ifnm, 'rb')  # input file # pylint: disable=unspecified-encoding,consider-using-with
        else:
            logger.debug('reading from the pre-opened stream %r', fin)
            self._ifile = cast('BufferedReader', fin)

        # NOTE: a Windows pipe says it is seekable and then does not seek (#2097).
        if not can_seek(self._ifile):
            logger.debug('input stream is not seekable, wrapping it in SeekableReader')
            # NOTE: ``stream_closing`` follows ownership, closing only a handle this class opened; a
            # non-seekable stream always came from the caller, so this matches ``_cleanup`` (#610).
            self._ifile = SeekableReader(self._ifile, stream_opts.buffer_size, stream_opts.buffer_save,
                                         stream_opts.buffer_path, stream_closing=self._flag_s)
        elif not hasattr(self._ifile, 'peek'):
            logger.debug('input stream has no peek(), wrapping it in PeekableStream')
            self._ifile = cast('BufferedReader', PeekableStream(self._ifile))

        # NOTE: the #606 backstop for an extraction abandoned before EOF, a ``weakref.finalize`` as
        # GraalPy never calls ``__del__`` (#1997); it holds the owned stream only, never ``self``.
        self._finalizer = None
        if self._owns_input():
            self._finalizer = weakref.finalize(self, _release_input, self._ifile)

        # NOTE: ``fmt`` is None exactly when ``dump`` is, i.e. under ``_flag_q``.
        if fmt is not None:
            output, ext = self.__output__[fmt]
            if ext is None:
                warn(f'unsupported output format: {fmt!r}; disabled file output feature',
                     FormatWarning, stacklevel=stacklevel())
            if isinstance(output, ModuleDescriptor):
                output = output.klass
                self.__output__[fmt] = (output, ext)  # update mapping upon import
            dumper = make_dumper(output)

            # NOTE: make_dumper() names every subclass it builds 'DictDumper', so the
            # useful name is the output class it wraps.
            logger.debug('dumping %s output to %s via %s', fmt, ofnm, output.__name__)
            # NOTE: only the writer *class*; :meth:`_open_output` creates the writer
            # once the engine has read the global header the PCAP writer needs.
            self._ofile = dumper  # output file
        else:
            logger.debug('file output disabled')

        # NOTE: peek() reads the magic number without moving the file pointer,
        # but may return other than 4 bytes, hence the [:4].
        try:
            self._magic = self._ifile.peek(4)[:4]
            if len(self._magic) < 4:
                # NOTE: a pipe or raw stream may answer ``peek``'s one read with fewer
                # than four octets, so read them instead and seek back (#1586).
                position = self._ifile.tell()
                self._magic = self._ifile.read(4)
                self._ifile.seek(position, os.SEEK_SET)

            self.run()    # start extraction
        except BaseException:
            # NOTE: a raising constructor leaves the caller nothing to close (#2100), so ``_cleanup``
            # releases input and engine (#2107); ``failed`` skips the trace and keeps this error.
            self._cleanup(failed=True)
            raise

    def __iter__(self) -> 'Extractor':
        """Iterate and parse PCAP frame.

        Raises:
            IterableError: If :attr:`self._flag_a <pcapkit.foundation.extraction.Extractor._flag_a>`
                is :data:`True`, as such operation is not applicable.

        """
        if not self._flag_a:
            return self
        raise IterableError("'Extractor(auto=True)' object is not iterable")

    def __next__(self) -> '_P':
        """Iterate and parse next PCAP frame.

        It will call :meth:`self._exeng.read_frame <pcapkit.foundation.engines.engine.EngineBase.read_frame>`
        to parse next PCAP frame internally, until the EOF reached;
        then it calls :meth:`self._cleanup <_cleanup>` for the aftermath.

        """
        while True:
            try:
                return self._exeng.read_frame()
            except (EOFError, StopIteration) as error:
                warn('EOF reached', ExtractionWarning, stacklevel=stacklevel())

                # See :meth:`_note_eof_progress`: ``no_eof`` retries a live capture
                # that has merely paused, and gives up on an exhausted one (#620).
                if self._flag_n and self._note_eof_progress():
                    continue

                self._cleanup()
                raise StopIteration from error  # pylint: disable=raise-missing-from
            except KeyboardInterrupt:
                self._cleanup()
                raise

    def __call__(self) -> '_P':
        """Works as a simple wrapper for the iteration protocol.

        Raises:
            CallableError: If :attr:`self._flag_a <pcapkit.foundation.extraction.Extractor._flag_a>`
                is :data:`True`, as such operation is not applicable.

        """
        if not self._flag_a:
            while True:
                try:
                    return self._exeng.read_frame()
                except (EOFError, StopIteration):
                    warn('EOF reached', ExtractionWarning, stacklevel=stacklevel())

                    # See :meth:`_note_eof_progress`. Once the input is finished
                    # there is no frame left to return, so the error is the only
                    # truthful answer this form can give -- ``no_eof`` defers it
                    # rather than suppressing it outright (#620).
                    if self._flag_n and self._note_eof_progress():
                        continue

                    self._cleanup()
                    raise
                except KeyboardInterrupt:
                    self._cleanup()
                    raise
        raise CallableError("'Extractor(auto=True)' object is not callable")

    def __enter__(self) -> 'Extractor':
        """Uses :class:`Extractor` as a context manager."""
        return self

    def __exit__(self, exc_type: 'Type[BaseException] | None', exc_value: 'BaseException | None',
                 traceback: 'TracebackType | None') -> 'None':  # pylint: disable=unused-argument
        """Release what this class holds when the ``with`` block exits.

        The engine is always closed. The input stream is closed only *if this
        class owns it* -- the rule of :issue:`610`, as :meth:`_owns_input` writes
        it down and :meth:`_cleanup` and the backstops already follow. A stream
        the caller supplied stays open for the caller to close, so leaving the
        block does not close it behind the caller's back (:issue:`1999`).

        For a caller's non-seekable stream, the stream this class owns is the
        :class:`~pcapkit.corekit.io.SeekableReader` wrapped around it, and that
        wrapper is closed; it was built with ``stream_closing`` off, so closing
        it leaves the caller's stream underneath open.

        Both go through :meth:`_release`, the close path :meth:`_cleanup` shares.
        Unlike :meth:`_cleanup`, this neither finishes the flow tracer nor sets
        :attr:`_flag_e`: leaving the block is not the end of the capture -- an
        extraction with ``auto=False`` may be left before end of file, or on an
        error -- so there is nothing it can truthfully report as over, and an
        extraction that did reach the end has already been through
        :meth:`_cleanup`. An error from the engine's close propagates.

        """
        logger.debug('closing %s on context exit after %d frame(s)', self._ifnm, self._frnum)
        # NOTE: ownership, not the ``with`` statement, decides who closes the
        # input (#610, #1999); entering the block does not take the caller's stream.
        self._release()

    def __del__(self) -> 'None':
        """Release the input stream if this class still owns an open one.

        A backstop for the extraction that is *abandoned* rather than finished:
        with ``auto=False`` the caller drives :meth:`__next__` itself, and one that
        stops before end of file never reaches :meth:`_cleanup` at all, so the
        ownership rule there never gets to run. The handle then survives until the
        interpreter collects it, and CPython announces that with a
        ``ResourceWarning`` raised wherever collection happens to run, which can be
        far from the code that abandoned the handle (:issue:`606`).

        GraalPy never calls this method, so the same close is also registered as
        the :class:`weakref.finalize` in :attr:`_finalizer`, which runs on either
        interpreter (:issue:`1997`). This method stays for whoever calls it
        directly, a subclass extending it through :func:`super` among them, and
        both are safe to run for one stream: whichever comes second finds it
        already closed.

        This is a backstop and not the recommended route: collection is not
        deterministic, and :class:`Extractor` takes part in a reference cycle
        through its engine, so a handle can outlive its last reference until the
        cyclic collector runs. Use :class:`Extractor` as a context manager -- see
        :meth:`__enter__` -- where the moment of release matters.

        Note:
            A finaliser must not raise, so this reads through
            :attr:`~object.__dict__` rather than attribute access. That matters
            for more than tidiness: ``_flag_s`` is assigned early in
            :meth:`__init__` and ``_ifile`` only much later, so a constructor
            that fails in between -- an unreadable path, or a negative
            :attr:`ReassemblyOptions.timeout
            <pcapkit.foundation.options.ReassemblyOptions.timeout>` -- leaves
            an instance whose flag says "mine" and which has no stream at all. The close itself is guarded too, that
            being what a close during interpreter shutdown can fail at.

        """
        if not self._owns_input():
            return
        _release_input(self.__dict__['_ifile'])

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _register_internal_engine(cls, name: 'str', engine: 'ModuleDescriptor[EngineBase] | Type[EngineBase]') -> 'None':
        """Register an engine for pcapkit's own use, bypassing the public guard.

        Unlike :meth:`register_engine`, accepts a class deriving only from
        :class:`~pcapkit.foundation.engines.engine.EngineBase`, which is how every
        built-in engine is written. Not part of the public API.

        Arguments:
            name: engine name, lower-cased
            engine: module descriptor or an
                :class:`~pcapkit.foundation.engines.engine.EngineBase` subclass

        Raises:
            RegistryError: If ``name`` is not a :obj:`str`, or ``engine`` is not an
                :class:`~pcapkit.foundation.engines.engine.EngineBase` subclass.

        Warns:
            RegistryWarning: If a different class is already registered under
                ``name``; it is overwritten.

        """
        name = _registry_key('engine', name)
        if isinstance(engine, ModuleDescriptor):
            engine = engine.klass
        if not issubclass(engine, EngineBase):
            raise RegistryError(f'Extractor._register_internal_engine: engine must be an EngineBase subclass, not {engine!r}')
        incumbent = cls.__engine__.get(name)
        if incumbent is not None and incumbent is not engine:
            warn(f'engine {name} already registered, overwriting', RegistryWarning)
        cls.__engine__[ExtractorEngine.extend(name)] = engine

    @classmethod
    def _register_internal_reassembly(cls, protocol: 'str', reassembly: 'ModuleDescriptor[ReassemblyBase] | Type[ReassemblyBase]') -> 'None':
        """Register a reassembly class for pcapkit's own use, bypassing the public guard.

        Unlike :meth:`register_reassembly`, accepts a class deriving only from
        :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase`, which is how every
        built-in is written. Not part of the public API.

        Arguments:
            protocol: protocol name, lower-cased
            reassembly: module descriptor or a
                :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase` subclass

        Raises:
            RegistryError: If ``protocol`` is not a :obj:`str`, or ``reassembly``
                is not a
                :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase` subclass.

        Warns:
            RegistryWarning: If a different class is already registered under
                ``protocol``; it is overwritten.

        """
        protocol = _registry_key('reassembly', protocol)
        if isinstance(reassembly, ModuleDescriptor):
            reassembly = reassembly.klass
        if not issubclass(reassembly, ReassemblyBase):
            raise RegistryError(f'Extractor._register_internal_reassembly: reassembly must be a ReassemblyBase subclass, not {reassembly!r}')
        incumbent = cls.__reassembly__.get(protocol)
        if incumbent is not None and incumbent is not reassembly:
            warn(f'reassembly {protocol} already registered, overwriting', RegistryWarning)
        cls.__reassembly__[ReassemblyName.extend(protocol)] = reassembly

    @classmethod
    def _register_internal_traceflow(cls, protocol: 'str', traceflow: 'ModuleDescriptor[TraceFlowBase] | Type[TraceFlowBase]') -> 'None':
        """Register a traceflow class for pcapkit's own use, bypassing the public guard.

        Unlike :meth:`register_traceflow`, accepts a class deriving only from
        :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowBase`, which is how every
        built-in is written. Not part of the public API.

        Arguments:
            protocol: protocol name, lower-cased
            traceflow: module descriptor or a
                :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowBase` subclass

        Raises:
            RegistryError: If ``protocol`` is not a :obj:`str`, or ``traceflow``
                is not a
                :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowBase` subclass.

        Warns:
            RegistryWarning: If a different class is already registered under
                ``protocol``; it is overwritten.

        """
        protocol = _registry_key('traceflow', protocol)
        if isinstance(traceflow, ModuleDescriptor):
            traceflow = traceflow.klass
        if not issubclass(traceflow, TraceFlowBase):
            raise RegistryError(f'Extractor._register_internal_traceflow: traceflow must be a TraceFlowBase subclass, not {traceflow!r}')
        incumbent = cls.__traceflow__.get(protocol)
        if incumbent is not None and incumbent is not traceflow:
            warn(f'traceflow {protocol} already registered, overwriting', RegistryWarning)
        cls.__traceflow__[TraceFlowName.extend(protocol)] = traceflow

    @classmethod
    def _traceflow_class(cls, protocol: 'TraceFlowName | str') -> 'Type[TraceFlowBase]':
        """The flow tracing class registered under a protocol name, imported.

        Arguments:
            protocol: protocol name, matched lower-cased

        Returns:
            The class, which replaces its module descriptor in
            :attr:`__traceflow__`.

        Raises:
            FormatError: If no flow tracer is registered under ``protocol``.
            RegistryError: If ``protocol`` is not a :obj:`str`.

        """
        name = _registry_key('traceflow', protocol)
        trace_cls = cls.__traceflow__.get(name)
        if trace_cls is None:
            raise FormatError(f'unsupported flow tracing protocol: {protocol!r}')
        if isinstance(trace_cls, ModuleDescriptor):
            trace_cls = trace_cls.klass
            cls.__traceflow__[name] = trace_cls  # update mapping upon import
        return trace_cls

    def _select_engine(self) -> 'Optional[Type[EngineBase]]':
        """Settle which extraction engine will actually run.

        An engine that is unknown, not installed, or rules itself out via
        :meth:`~pcapkit.foundation.engines.engine.EngineBase.unsupported_reason`
        is replaced by the :term:`default engine`, and :attr:`self._exnam
        <pcapkit.foundation.extraction.Extractor._exnam>` is updated to match.
        :meth:`__init__` calls this before choosing the output format, so that
        the choice reflects the engine that runs rather than the one requested.

        Calling it again is silent: a fallback has already set the name to
        ``'default'``, and an engine that passed the checks passes them again.

        Warns:
            pcapkit.utilities.warnings.EngineWarning: If the extraction engine is not
                available: its dependency is not installed, its
                :meth:`~pcapkit.foundation.engines.engine.EngineBase.unsupported_reason`
                rules it out, or the supplied engine is unknown.

        Returns:
            The engine class to run, or :data:`None` for the default engine,
            which :meth:`run` picks from the input's magic number.

        """
        logger.debug('requested extraction engine: %s', self._exnam)

        if self._exnam in self.__engine__:  # check if engine is supported
            eng = self.__engine__[self._exnam]
            if isinstance(eng, ModuleDescriptor):
                eng = eng.klass

            # An engine may rule itself out before the import is even attempted.
            # Asking it is necessary because ``import_test`` can only see whether
            # the top-level module imports, which is not the same question: a
            # package whose *submodules* fail leaves the guard satisfied and the
            # failure to escape from the engine's constructor instead. The base
            # class answers :data:`None`, so only engines with a real limitation
            # override it.
            #
            # NOTE: one probe serves both calls of this method and the engine's
            # constructor in ``run``, rather than one each (#2113).
            if not hasattr(self, '_exprb'):
                self._exprb = _pcap_backend.Memo()
            with self._exprb:
                reason = eng.unsupported_reason()
            if reason is not None:
                logger.debug('engine %s is unavailable: %s', eng.name, reason)
                warn(f'engine {eng.name} is not supported on this interpreter '
                     f'({reason}); using default engine instead',
                     EngineWarning, stacklevel=stacklevel())
                self._exnam = ExtractorEngine.DEFAULT
            elif self.import_test(eng.module, name=eng.name) is not None:  # type: ignore[arg-type]
                return eng
            else:
                # ``import_test`` has already warned that the package is absent;
                # warning again here would report one problem twice.
                self._exnam = ExtractorEngine.DEFAULT  # using default/pcapkit engine

        if self._exnam not in (ExtractorEngine.DEFAULT, ExtractorEngine.PCAPKIT):
            warn(f'unsupported extraction engine: {str(self._exnam)!r}; '
                 'using default engine instead', EngineWarning, stacklevel=stacklevel())
            self._exnam = ExtractorEngine.DEFAULT  # using default/pcapkit engine
        return None

    def _open_output(self, **kwargs: 'Any') -> 'None':
        """Create the output writer.

        The built-in engines call this at their global-header step. The PCAP
        engine passes the header's fields as ``protocol``, ``byteorder``,
        ``nanosecond``, ``version``, ``thiszone``, ``sigfigs`` and ``snaplen``:
        :class:`~pcapkit.dumpkit.pcap.PCAPIO` writes its own global header from
        them, :class:`~pcapkit.dumpkit.pcapng.PCAPNGIO` its section and interface
        from those it takes, and the other writers take none of them. The PCAP-NG
        engine passes its first section's ``byteorder``.
        :meth:`run` calls it again, without arguments, after the engine has
        started, for the engines that have no such step. Only the first call has
        an effect.

        Under split mode, i.e. :attr:`self._flag_f <Extractor._flag_f>` is
        :data:`True`, :attr:`self._ofile <Extractor._ofile>` stays a factory,
        with ``kwargs`` bound, that the engines call once per output file.

        Args:
            **kwargs: Global header fields for the writer.

        .. versionchanged:: 1.13.0

           The writer is given only the fields its ``__init__`` declares, or
           all of them where it takes ``**kwargs``, since a :mod:`dictdumper`
           writer refuses a keyword it does not declare (:issue:`3699`).

        """
        if self._flag_q or self._flag_o:
            return
        self._flag_o = True

        # NOTE: until here, the writer class :meth:`__init__` set.
        writer = cast('Type[Dumper]', self._ofile)
        kwargs = writer_kwargs(writer, kwargs)

        if self._flag_f:
            self._ofile = cast('Type[Dumper]', functools.partial(writer, **kwargs))
        else:
            self._ofile = writer(cast('str', self._ofnm), **kwargs)

    def _check_trace(self, trace: 'TraceFlowOptions') -> 'None':
        """Check each enabled flow tracer's output settings, before a directory is made.

        Arguments:
            trace: the flow tracing settings

        Raises:
            FormatError: If an enabled flow tracer has no dumper registered for
                ``trace.format``.
            EndianError: If ``trace.byteorder`` is neither ``'big'`` nor ``'little'``.

        """
        for name in trace.protocols:
            # NOTE: ``__output__`` is a defaultdict; subscripting would insert the unknown format.
            entry = self._traceflow_class(name).__output__.get(trace.format)
            if entry is None or entry[1] is None:
                raise FormatError(f'unknown flow tracing format: {trace.format!r}')
        if trace.byteorder not in ('big', 'little'):
            raise EndianError(f'unknown flow tracing byte order: {trace.byteorder!r}')

    @staticmethod
    def _options(name: 'str', value: 'Any', kind: 'Type[Info]') -> 'Any':
        """Check an options argument, reading a list of names as ``kind`` would.

        Arguments:
            name: the parameter, for the error message
            value: the argument given
            kind: its options class; one taking ``protocols`` also accepts a
                list of names, read as ``kind(protocols=value)``

        Returns:
            ``value`` as ``kind``, or :data:`None`.

        Raises:
            RegistryError: If ``value`` is neither :data:`None`, ``kind``, nor
                a list of names where ``kind`` takes one.

        """
        if value is None or isinstance(value, kind):
            return value
        if (kind in (ReassemblyOptions, TraceFlowOptions) and not isinstance(value, (str, bytes))
                and isinstance(value, collections.abc.Iterable)):
            return kind(protocols=value)
        expected = f'a list of registered names or {kind.__name__}' if kind in (ReassemblyOptions, TraceFlowOptions) \
            else kind.__name__
        raise RegistryError(f"'Extractor({name}={value!r})': expected None or {expected}")

    def _owns_input(self) -> 'bool':
        """Whether the input stream is this class's to close.

        The one place the ownership rule of :issue:`610` is written down, so that
        :meth:`_cleanup`, :meth:`__exit__`, :meth:`__del__` and the registration
        of :attr:`_finalizer` cannot drift apart on it.

        Returns:
            :data:`True` when the input stream was opened by this class and is
            therefore its to release -- ``fin`` given as a path, i.e.
            :attr:`self._flag_s <Extractor._flag_s>` set, or a
            :class:`~pcapkit.corekit.io.SeekableReader` this class wrapped around
            a caller's non-seekable stream. :data:`False` for a stream the caller
            supplied and still owns, and :data:`False` when there is no stream at
            all.

        Note:
            The :data:`True` cases are written as separate tests rather than
            folded together because they *can* in principle coincide -- a path
            naming something non-seekable would be opened here and then wrapped --
            and the answer has to be :data:`True` for both halves of it. That
            cannot arise, since :meth:`make_name` admits a path only through
            :func:`os.path.isfile`, which is :data:`False` for a FIFO or a device,
            and a regular file is always seekable. The second test is therefore
            defensive rather than dead, and is the reason
            ``SeekableReader(..., stream_closing=self._flag_s)`` passes the flag
            instead of :data:`False`.

        """
        # NOTE: read through ``__dict__`` and answered for the stream, so a constructor that
        # failed between setting ``_flag_s`` and ``_ifile`` yields :data:`False`, not an error.
        ifile = self.__dict__.get('_ifile')
        if ifile is None:
            return False
        if self.__dict__.get('_flag_s'):
            return True
        return isinstance(ifile, SeekableReader)

    def _detach_finalizer(self) -> 'None':
        """Unregister :attr:`_finalizer`, once the input has been closed on purpose.

        A finished extraction then leaves nothing registered against its stream:
        neither a second close at collection nor a reference that keeps the stream
        alive until the extractor is collected.

        """
        # NOTE: read through ``__dict__``, as ``_owns_input`` does, for an
        # instance whose constructor did not get as far as registering one.
        finalizer = self.__dict__.get('_finalizer')
        if finalizer is not None:
            finalizer.detach()

    def _note_eof_progress(self) -> 'bool':
        """Record this end of stream, and say whether the input advanced to reach it.

        This is the termination condition for ``no_eof``. The flag means
        "end of stream is not necessarily the end of the capture" -- which is true
        of a live capture, and is why :mod:`pcapkit.__main__` sets it for
        ``fin='-'`` -- so the extraction retries rather than stopping. Without a
        way to decide when the stream is *genuinely* finished, an exhausted one
        raises end of stream again on every retry, which is the spin
        :issue:`620` reported.

        The signal is the input's own position. End of stream is raised by
        :func:`~pcapkit.corekit.decorators.prepare` when the bytes remaining in
        the stream measure zero, and it restores the position before raising, so
        the position at end of stream is stable. Two consecutive ends of stream at
        the *same* position therefore mean nothing arrived between them.

        What "between them" covers, exactly
        -----------------------------------

        For a **pipe**, everything, and the live-capture case is safe. A blocking
        read on a pipe whose writer is open but idle *blocks*; it does not report
        end of stream. So a pipe reports it only once the writer has closed --
        permanently -- and a capture that merely pauses never reaches here at all.

        For a **seekable regular file**, only the microseconds between two
        immediately consecutive probes, because such a file does not block -- it
        reports end of stream at once. So an extraction over a file that is still
        being appended to ends at the data present when it got there, rather than
        following the writer. That is a deliberate narrowing, and it is measured:
        a file gaining its last record 0.6s in yields five of its six frames here,
        where an unbounded retry yields all six. Unbounded retrying is the defect
        :issue:`620` reports, so *some* stopping rule had to be chosen, and a
        timed grace period would only make the cut-off intermittent rather than
        absent.
        Following a growing file wants a deliberate policy of its own; see the
        note in :file:`docs/source/changelog/1.5.0.rst`.

        Warning:
            **Not idempotent.** Each call consumes one end-of-stream observation
            by overwriting :attr:`_eof_mark`, so calling it twice for one end of
            stream spends the retry it would have granted. Call it exactly once
            per handler, which is what each call site does.

        Returns:
            :data:`True` when retrying may yet produce a frame -- this is the first
            end of stream, or the input has advanced since the last one.
            :data:`False` when the input is standing still and the loop should stop.

        """
        try:
            position = self._ifile.tell()
        except (OSError, ValueError):
            # An input that cannot say where it is cannot be shown to be making
            # progress either, and stopping is the safe answer: the alternative
            # is the unbounded loop this method exists to end.
            return False

        previous, self._eof_mark = self._eof_mark, position
        return previous is None or position > previous

    def _cleanup(self, *, failed: 'bool' = False) -> 'None':
        """Cleanup after extraction & analysis.

        The method sets :attr:`self._flag_e <pcapkit.foundation.extraction.Extractor._flag_e>`
        as :data:`True` and then calls :meth:`_release`, which closes the input
        file *if this class opened it* and calls
        :meth:`self._exeng.close <pcapkit.foundation.engines.engine.EngineBase.close>`.

        That proviso is the whole of it: a handle opened here -- ``fin`` given as
        a path, i.e. :attr:`self._flag_s <Extractor._flag_s>` set -- is closed,
        and a stream the caller supplied is left alone for the caller to close
        when it is done with it.

        It also tells every enabled flow tracer the capture has ended, via
        :meth:`TraceFlow.finish <pcapkit.foundation.traceflow.traceflow.TraceFlow.finish>`.
        That is the point at which a traced flow nothing has superseded can be
        said to be over, so it is where such a flow is finalised and its callbacks
        run. This method can run more than once for one extraction -- each call to
        :meth:`__next__` or :meth:`__call__` that reaches the end of a
        caller-supplied stream runs it again -- so ``finish`` is required to be
        idempotent rather than guarded here. Every tracer is finished whatever
        another's ``finish`` raises, as a raising flow tracing callback makes it:
        the first :exc:`Exception` propagates once the last has run, and any
        other :exc:`BaseException` at once. Either way the input and the engine
        are released as under ``failed`` (:issue:`2857`, :issue:`2843`).

        Arguments:
            failed: whether the extraction stopped on an error instead, which is
                the constructor raising (:issue:`2100`, :issue:`2107`). The input
                and the engine are still released, but the capture has not ended,
                so the flow tracer is not finished -- its callbacks would report
                flows of a capture that was never read to its end -- and
                :attr:`_flag_e` is not set. The constructor may have failed before
                choosing an engine, as an unknown format does, and then there is
                none to close. An :exc:`Exception` from the engine's close is
                logged rather than raised, so it cannot replace the error that
                stopped the constructor.

        """
        # pylint: disable=attribute-defined-outside-init
        logger.debug('cleaning up after %d frame(s) from %s', self._frnum, self._ifnm)
        if failed:
            self._release(failed=True)
            return

        self._flag_e = True
        if self._flag_t:
            try:
                self._finish_traceflow()
            except BaseException:
                # NOTE: a raising callback still releases input and engine (#2857); ``failed``
                # logs an error from the engine's close, so the callback's is the one raised.
                self._release(failed=True)
                raise
        self._release()

    def _finish_traceflow(self) -> 'None':
        """Finish every enabled flow tracer, whatever another's ``finish`` raises.

        So one tracer's raising callback leaves no other's flows unfinalised, as
        :func:`~pcapkit.utilities.callbacks.run_callbacks` runs callbacks.

        Raises:
            Exception: The first :exc:`Exception` a tracer's ``finish`` raised,
                once the last has run; a later one is logged at debug level. Any
                other :exc:`BaseException` propagates at once.

        """
        error = None  # type: Optional[Exception]
        for (name, tracer) in self._trace.items():
            try:
                tracer.finish()
            except Exception as exc:  # pylint: disable=broad-except
                if error is None:
                    error = exc
                    continue
                # NOTE: logged rather than raised, so it cannot replace the first error.
                logger.debug('%s flow tracer raised on finish after an earlier one', name, exc_info=True)
        if error is not None:
            raise error

    def _release(self, *, failed: 'bool' = False) -> 'None':
        """Close the input this class owns, and the engine.

        The one close path, shared by :meth:`_cleanup` and :meth:`__exit__`, so
        that the two cannot drift apart on what is released or in which order.

        Arguments:
            failed: see :meth:`_cleanup`. When set, a missing engine is skipped and
                an :exc:`Exception` from its close is logged rather than raised.

        """
        # NOTE: ownership, not seekability, decides who closes the input (#610): keying on
        # ``not self._flag_s`` leaks our own handle (#606) and closes the caller's.
        if self._owns_input():
            self._ifile.close()
        self._detach_finalizer()

        if not failed:
            self._exeng.close()
            return

        # NOTE: read through ``__dict__``, as ``_owns_input`` does: a constructor
        # that failed before choosing an engine leaves no ``_exeng`` (#2107).
        engine = self.__dict__.get('_exeng')
        if engine is None:
            return
        try:
            engine.close()
        except Exception:  # pylint: disable=broad-except
            # NOTE: the error that stopped the constructor is the one to report;
            # letting the close's escape here would replace it (#2107).
            logger.debug('engine %s failed to close after the constructor raised',
                         type(engine).__name__, exc_info=True)
