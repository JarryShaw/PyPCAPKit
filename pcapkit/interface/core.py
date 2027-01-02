# -*- coding: utf-8 -*-
"""Core Interface
====================

.. module:: pcapkit.interface.core

:mod:`pcapkit.interface.core` defines the user-facing functions and
macros, which wrap the classes of :mod:`pcapkit.foundation`.

"""
import sys
from typing import TYPE_CHECKING, cast

from pcapkit.dumpkit.common import DumpFormat
from pcapkit.foundation.engines.engine import ExtractorEngine
from pcapkit.foundation.extraction import Extractor
from pcapkit.protocols.protocol import Layer, ProtocolBase
from pcapkit.utilities.exceptions import RegistryError

if TYPE_CHECKING:
    from typing import IO, Iterable, Literal, Mapping, Optional, Type

    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    # NOTE: runtime names are imported apart from guard-only ones, since a failed
    # import strands every name after it in the documentation build (#4328).
    from pcapkit.foundation.extraction import Protocols, VerboseHandler
    from pcapkit.foundation.options import (DumpOptions, ReassemblyOptions, StreamOptions,
                                            TraceFlowOptions)
    from pcapkit.foundation.reassembly.reassembly import ReassemblyBase, ReassemblyName
    from pcapkit.foundation.traceflow.traceflow import TraceFlowBase, TraceFlowName

__all__ = [
    'extract', 'reassemble', 'trace',                       # interface functions
    'TREE', 'JSON', 'PLIST', 'PCAP', 'PCAP_NG',             # format macros
    'JSONL', 'TOML', 'YAML',                                # format macros
    'LINK', 'INET', 'TRANS', 'APP', 'RAW',                  # layer macros
    'DPKT', 'Scapy', 'PyShark', 'PCAPKit',                  # engine macros
    'PyPCAP', 'PCAP_CT', 'PyPCAPFile',                      # engine macros
]

# output file formats, each a ``DumpFormat`` member (#4456)
TREE = DumpFormat.TREE
JSON = DumpFormat.JSON
PLIST = DumpFormat.PLIST
PCAP = DumpFormat.PCAP
# NOTE: not ``PCAPNG``, which ``pcapkit`` and ``pcapkit.all`` bind to the protocol (#3047).
PCAP_NG = DumpFormat.PCAPNG
JSONL = DumpFormat.JSONL
TOML = DumpFormat.TOML
YAML = DumpFormat.YAML

# layer thresholds, each a ``Layer`` member but ``RAW``, which sets no limit (#4456)
RAW = 'none'
LINK = Layer.LINK
INET = Layer.INTERNET
TRANS = Layer.TRANSPORT
APP = Layer.APPLICATION

# extraction engines
#
# NOTE: a third-party value is the engine's key in ``Extractor.__engine__``, not
# its display name; an unknown key only warns and falls back to ``'default'``. Each
# is an ``ExtractorEngine`` member (#4368).
DPKT = ExtractorEngine.DPKT
Scapy = ExtractorEngine.SCAPY
PCAPKit = ExtractorEngine.DEFAULT
PyShark = ExtractorEngine.PYSHARK
PyPCAP = ExtractorEngine.PYPCAP
PCAP_CT = ExtractorEngine.PCAP_CT
PyPCAPFile = ExtractorEngine.PYPCAPFILE


def extract(fin: 'str | IO[bytes]', *,
            dump: 'Optional[DumpOptions]' = None,
            engine: 'ExtractorEngine' = ExtractorEngine.DEFAULT,
            layer: 'Optional[Layer | Type[ProtocolBase]]' = None,
            protocol: 'Protocols | str | None' = None,
            context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
            reassembly: 'ReassemblyOptions | Iterable[ReassemblyName | str] | None' = None,
            traceflow: 'TraceFlowOptions | Iterable[TraceFlowName | str] | None' = None,
            stream: 'Optional[StreamOptions]' = None,
            auto: 'bool' = True, store: 'bool' = True,
            verbose: 'bool | VerboseHandler' = False) -> 'Extractor':
    """Extract a PCAP file.

    Arguments:
        fin: file name to be read, as named, or a binary IO object;
            if the file does not exist, raise :exc:`~pcapkit.utilities.exceptions.FileNotFound`
        dump: output settings, a
            :class:`~pcapkit.foundation.options.DumpOptions`; :data:`None`
            writes no output
        engine: extraction engine to be used
        layer: extract til which layer, a :class:`~pcapkit.protocols.protocol.Layer`
            member, or a protocol class
        protocol: extract til which protocol, a
            :class:`~pcapkit.protocols.protocol.ProtocolName` member, a :class:`str`
            naming a protocol in any case, such as the alias ``'HTTP/2'``, or a
            protocol class or instance
        context: caller supplied parsing context for protocols that need
            information not carried on the wire, keyed by protocol index ID --
            cf. :mod:`pcapkit.corekit.context`. The motivating case is
            :class:`~pcapkit.protocols.internet.esp.protocol.ESP`, which needs the
            Security Association to find the trailer and decrypt the payload::

                >>> from pcapkit.protocols.internet.esp.protocol import (Cipher, ESPContext,
                ...                                            SecurityAssociation)
                >>> sa = SecurityAssociation(spi=0x4321, encryption=Cipher.AES_CBC,
                ...                          encryption_key=key)
                >>> extraction = pcapkit.extract('esp.pcap', context=ESPContext(sa))

        reassembly: reassembly settings, a
            :class:`~pcapkit.foundation.options.ReassemblyOptions`, or the
            names of the reassemblers to enable, each a
            :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` member
            or the :class:`str` naming one in any case; :data:`None`, or no names,
            reassembles nothing
        traceflow: flow tracing settings, a
            :class:`~pcapkit.foundation.options.TraceFlowOptions`, or the names
            of the flow tracers to enable, each a
            :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` member or
            the :class:`str` naming one in any case; :data:`None`, or no names,
            traces nothing
        stream: input stream settings, a
            :class:`~pcapkit.foundation.options.StreamOptions`; :data:`None`
            takes their defaults
        auto: if automatically run till EOF
        store: if store extracted packet info
        verbose: a :obj:`bool` value or a function that takes the
            :class:`~pcapkit.foundation.extraction.Extractor`
            instance and current parsed frame (depends on engine selected) as
            parameters to print verbose output information

    Returns:
        An :class:`~pcapkit.foundation.extraction.Extractor` object.

    .. versionchanged:: 1.1.1.post2

       ``strict`` is renamed ``reasm_strict``, with no alias, and
       ``reasm_store`` is inserted after it, so a positional argument from
       ``trace`` onwards moves one place along.

    .. versionchanged:: 1.5.0

       ``reasm_timeout``, ``trace_bidirectional`` and ``trace_analyse`` are
       inserted among the positional parameters and ``context`` is appended,
       so a positional argument after ``reasm_store`` has to move to a
       keyword. Flows are traced bidirectionally by default, and IPv4 and IPv6
       reassembly buffers expire after 60 seconds of capture time.

    .. versionchanged:: 1.6.0

       ``dtls`` is inserted after ``tcp``, so a positional argument from
       ``buffer_size`` onwards moves one place along.

    .. versionchanged:: 1.7.0

       Takes exactly the parameters of
       :class:`~pcapkit.foundation.extraction.Extractor`, whose 1.7.0 note
       lists what is grouped and what is removed (:issue:`2836`).

    .. versionchanged:: 1.13.0

       ``engine`` is typed as an
       :class:`~pcapkit.foundation.engines.engine.ExtractorEngine` member and
       defaults to :attr:`ExtractorEngine.DEFAULT
       <pcapkit.foundation.engines.engine.ExtractorEngine.DEFAULT>`; a
       :class:`str` is still taken and converted (:issue:`4368`).

       ``layer`` is typed as a :class:`~pcapkit.protocols.protocol.Layer` member,
       and a :class:`str` is still taken and converted; ``protocol`` as a
       :class:`~pcapkit.protocols.protocol.ProtocolName` member or a :class:`str`,
       an alias included (:issue:`4456`).

       ``reassembly`` and ``traceflow`` take the names as
       :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` and
       :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` members, and a
       :class:`str` is read as the member it names (:issue:`4464`).

    """
    return Extractor(fin, dump=dump, engine=engine, layer=layer, protocol=protocol, context=context,
                     reassembly=reassembly, traceflow=traceflow, stream=stream, auto=auto, store=store,
                     verbose=verbose)


def reassemble(protocol: 'ReassemblyName | str | type[ProtocolBase]', *, strict: 'bool' = True,
               store: 'bool' = True, timeout: 'Optional[float]' = None) -> 'ReassemblyBase':
    """Reassemble fragmented datagrams.

    Arguments:
        protocol: protocol to be reassembled, a
            :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` member,
            the :class:`str` naming one in any case, or a protocol class, by the
            first of its :meth:`~pcapkit.protocols.protocol.ProtocolBase.id`
        strict: if :data:`True`, report a datagram that is not completely
            reassembled as the tuple of its received runs; otherwise as one
            contiguous payload
        store: if store reassembled datagrams
        timeout: reassembly timeout in seconds, on the capture's own clock;
            :data:`None` selects the protocol's own default

    Returns:
        A :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase` object of corresponding protocol.

    Raises:
        FormatError: If no reassembly is registered under ``protocol``.
        RegistryError: If the protocol name is not a :obj:`str`.

    .. versionchanged:: 1.5.0

       ``timeout`` is added. IPv4 and IPv6 buffers expire after 60 seconds of
       capture time by default, where 1.4.x held them for the life of the
       object.

    .. versionchanged:: 1.7.0

       Makes any registered reassembly, through
       :meth:`Extractor.make_reassembly
       <pcapkit.foundation.extraction.Extractor.make_reassembly>`, where it
       made IPv4, IPv6 and TCP only (:issue:`2814`). Takes exactly the
       keyword-only parameters of
       :class:`~pcapkit.foundation.reassembly.reassembly.Reassembly`, so
       ``store`` is added and ``strict`` defaults to :data:`True`, where it
       defaulted to :data:`False` (:issue:`2837`).

    .. versionchanged:: 1.13.0

       ``protocol`` takes a
       :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` member, and
       a :class:`str` is read as the member it names (:issue:`4464`).

    """
    if isinstance(protocol, type) and issubclass(protocol, ProtocolBase):
        protocol = protocol.id()[0]
    if not isinstance(protocol, str):
        raise RegistryError(f'reassembly name must be a str, not {protocol!r}')
    return Extractor.make_reassembly(protocol, strict=strict, store=store, timeout=timeout)


def _traceflow_name(protocol: 'Type[ProtocolBase]') -> 'TraceFlowName | str':
    """Name the flow tracer :func:`trace` makes for a protocol class.

    Args:
        protocol: protocol class

    Returns:
        The first of its :meth:`~pcapkit.protocols.protocol.ProtocolBase.id` if a
        flow tracer is registered under it; otherwise the name of the first
        registered flow tracer whose protocol the class derives from, as
        :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` and
        :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6` derive from the
        ``ip`` tracer's :class:`~pcapkit.protocols.internet.ip.protocol.IP`; and
        failing both, that first id, which :meth:`Extractor.make_traceflow
        <pcapkit.foundation.extraction.Extractor.make_traceflow>` refuses.

    .. versionadded:: 1.10.0

    """
    name = protocol.id()[0]
    if name.lower() in Extractor.__traceflow__:
        return name
    for key in list(Extractor.__traceflow__):
        tracer = Extractor._traceflow_class(key)  # pylint: disable=protected-access
        if issubclass(protocol, cast('Type[ProtocolBase]', tracer.protocol)):
            return key
    return name


def trace(protocol: 'TraceFlowName | str | type[ProtocolBase]', *, fout: 'str' = './tmp',
          format: 'DumpFormat' = DumpFormat.PCAP,  # pylint: disable=redefined-builtin
          byteorder: 'Literal["little", "big"]' = sys.byteorder,
          nanosecond: 'bool' = False, bidirectional: 'bool' = True,
          analyze: 'bool' = False, timeout: 'Optional[float]' = None) -> 'TraceFlowBase':
    """Trace flows.

    Arguments:
        protocol: protocol whose flows are to be traced, a
            :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName` member,
            the :class:`str` naming one in any case, or a protocol class, by the first of its
            :meth:`~pcapkit.protocols.protocol.ProtocolBase.id`, or else by the
            protocol of a registered tracer it derives from (see
            :func:`_traceflow_name`)
        fout: output root path
        format: output format, a :class:`~pcapkit.dumpkit.common.DumpFormat`
            member, or the :class:`str` it equals
        byteorder: output file byte order
        nanosecond: output nanosecond-resolution file flag
        bidirectional: whether both halves of a conversation are traced as one
            flow, which is the default
        analyze: whether each traced flow reassembles its application layer
        timeout: idle timeout in seconds, on the capture's clock; :data:`None`
            keeps every flow until :meth:`~pcapkit.foundation.traceflow.traceflow.TraceFlow.finish`

    Returns:
        A :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowBase` object.

    Raises:
        FormatError: If no flow tracer is registered under ``protocol``.
        RegistryError: If the protocol name is not a :obj:`str`.
        FieldValueError: If ``timeout`` is negative, NaN, or no real number of
            seconds.

    .. versionchanged:: 1.5.0

       ``bidirectional`` is added, and by default both directions of a
       conversation are traced as one flow; 1.4.x traced each direction as a
       flow of its own.

    .. versionchanged:: 1.7.0

       Makes any registered flow tracer, where it made TCP's only, and takes
       exactly the keyword-only parameters of
       :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlow`, so
       ``analyze`` is added and ``fout`` and ``format`` default to ``'./tmp'``
       and ``'pcap'`` (:issue:`2837`). Makes it through
       :meth:`Extractor.make_traceflow
       <pcapkit.foundation.extraction.Extractor.make_traceflow>`, as the
       extractor does (:issue:`2843`).

    .. versionchanged:: 1.10.0

       Takes ``timeout``, as the flow tracing classes do, and a protocol class
       whose first id names no tracer makes the tracer of a protocol it derives
       from, so :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` makes the
       ``ip`` one (:issue:`2956`).

    .. versionchanged:: 1.13.0

       ``format`` is a :class:`~pcapkit.dumpkit.common.DumpFormat` member, and a
       :class:`str` is read as the member it equals (:issue:`4456`). ``protocol``
       takes a :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName`
       member, and a :class:`str` is read as the member it names (:issue:`4464`).
       ``format`` takes ``'jsonl'``, ``'toml'`` and ``'yaml'`` (:issue:`4472`).

    """
    if isinstance(protocol, type) and issubclass(protocol, ProtocolBase):
        protocol = _traceflow_name(protocol)
    if not isinstance(protocol, str):
        raise RegistryError(f'traceflow name must be a str, not {protocol!r}')
    return Extractor.make_traceflow(protocol, fout=fout, format=format, byteorder=byteorder,
                                    nanosecond=nanosecond, bidirectional=bidirectional, analyze=analyze,
                                    timeout=timeout)
