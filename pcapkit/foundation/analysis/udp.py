# -*- coding: utf-8 -*-
"""UDP Datagram Analysis
===========================

.. module:: pcapkit.foundation.analysis.udp

:mod:`pcapkit.foundation.analysis.udp` contains
:func:`~pcapkit.foundation.analysis.udp.udp_datagram` only, which parses the
original UDP datagram that
:class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP` reassembled from its
FRAG fragments.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.protocols.transport.udp.protocol import UDP

if TYPE_CHECKING:
    from typing import Any, Iterable, Mapping, Optional, Type

    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.foundation.reassembly.udp.data import Datagram as UDP_Datagram
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = ['udp_datagram']


def udp_datagram(datagram: UDP_Datagram, *,
                 layer: Optional[str] = None,
                 protocol: Optional[str | ProtocolBase | Type[ProtocolBase]] = None,
                 context: Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]] = None) -> Optional[ProtocolBase]:  # pylint: disable=line-too-long
    """Parse the original UDP datagram reassembled by
    :class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP`.

    Its header and payload are parsed by :meth:`UDP.analyze_datagram
    <pcapkit.protocols.transport.udp.protocol.UDP.analyze_datagram>`, its user
    data dispatched on its ports and its surplus area read as the options of a
    reassembled datagram.

    Args:
        datagram: Reassembled datagram (:term:`reasm.udp.datagram`).
        layer: Layer to parse until, by name; :data:`None` sets no stop.
        protocol: Protocol to parse until, by name, class or instance;
            :data:`None` sets no stop.
        context: Caller supplied parsing context, in any shape
            :func:`~pcapkit.interface.core.extract` takes (cf.
            :mod:`pcapkit.corekit.context`); :data:`None` supplies none.

    Returns:
        The parsed datagram. A payload reported as one contiguous run is
        parsed whether or not ``datagram`` is complete, as ``strict=False``
        reports an incomplete one. :data:`None` if the payload is the tuple of
        runs received, as ``strict=True`` reports an incomplete one.

    Note:
        :attr:`Datagram.packet <pcapkit.foundation.reassembly.udp.data.Datagram.packet>`
        holds what this returns given the stops and context the extraction's
        engine parses its frames with, parsed on its first read, unless the
        reassembly's ``__protocol_type__`` names another protocol, which then
        parses it instead.

    """
    if isinstance(datagram.payload, tuple):
        return None
    # NOTE: Only those set, as the engine hands them (``EngineBase._setup_reassembly``).
    options = (('layer', layer), ('protocol', protocol), ('context', context))
    kwargs = {name: value for (name, value) in options if value is not None}  # type: dict[str, Any]
    return _analyze_datagram(UDP, datagram.header, datagram.payload, **kwargs)


def _analyze_datagram(protocol: Type[UDP], header: bytes, payload: bytes, /, **kwargs: Any) -> ProtocolBase:
    """Parse a reassembled datagram from its header and payload.

    :func:`udp_datagram` runs this, and so does the
    :class:`~pcapkit.foundation.reassembly.data.Deferred` that
    :class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP` stores as a
    datagram's ``packet``, with the reassembly's own protocol bound as
    ``protocol`` and the keywords its engine hands it as ``kwargs``.

    Args:
        protocol: The UDP protocol whose ``analyze_datagram`` parses the datagram.
        header: The datagram's rebuilt header.
        payload: The datagram after its header.
        **kwargs: Keyword arguments for ``analyze_datagram``: the stops and
            context the engine parses its frames with, which the reassembly
            hands on, or those :func:`udp_datagram` is given.

    Returns:
        The parsed datagram.

    """
    return protocol.analyze_datagram(header + payload, **kwargs)
