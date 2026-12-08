# -*- coding: utf-8 -*-
"""Options Read by Their Length
==================================

.. module:: pcapkit.corekit.schema.declared_length

:mod:`pcapkit.corekit.schema.declared_length` carries an option that
:class:`~pcapkit.corekit.fields.collections.OptionField` read by a Length
disagreeing with its fields through to the option's data, so that a protocol
rebuilt from that data writes the octets the Length declared (:issue:`3259`). The
option lists of TCP, IPv4, HOPOPT, IPv6-Opts, the Mobility Header, HIP, ICMPv6
Neighbor Discovery, SCTP and PCAP-NG read their options so (:issue:`3258`). SSL
keeps so, under every value, a ``ServerHello``'s ``key_share`` holding octets
after its ``KeyShareEntry`` (:issue:`3474`), and, under ``scapy``, an
``OCSPStatusRequest`` whose ``request_extensions_length`` disagrees with its
octets (:issue:`3351`), as IPv6-Route keeps the routing data of a cut header
read under ``scapy`` where its routing type's fields would build more
(:issue:`3398`). It is one of the :mod:`pcapkit.corekit.schema` helpers shared
across the schema layer, not part of the header schema framework in
:mod:`pcapkit.protocols.schema`; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.10.0

"""
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from typing import Any, Callable, Optional, TypeVar

    from pcapkit.protocols.data import Data
    from pcapkit.protocols.schema import Schema

    _DT = TypeVar('_DT', bound=Data)

__all__ = ['declared_octets', 'keep_declared', 'replay_declared']


def declared_octets(option: 'Schema', measure: 'Callable[[Any], int]') -> 'Optional[bytes]':
    """Return the octets an option's Length declares, where they disagree with its fields.

    Args:
        option: Option an :class:`~pcapkit.corekit.fields.collections.OptionField`
            unpacked.
        measure: The ``option_length`` of that field.

    Returns:
        The option's octets and the surplus kept as its ``__remainder__``, or
        the octets of the short read its Length ended inside its fields, which
        ``measure`` then gives as all the octets read; or the octets its fields
        read, where an engine framing it by its fields left its Length
        disagreeing with them, as the field marks it with ``__fields_framed__``
        (:issue:`3296`). :data:`None` for an option whose fields take its
        Length, and for one a capture cut, which the protocol's reader handles as
        a cut (:issue:`2694`).

    """
    record = option.__dict__
    if '__remainder__' in record:
        return bytes(option) + cast('bytes', record['__remainder__'])
    if '__short_read__' in record and measure(option) == sum(map(len, option.__buffer__.values())):
        return bytes(option)
    if record.get('__fields_framed__'):
        return b''.join(option.__buffer__.values())
    return None


def keep_declared(data: '_DT', octets: 'Optional[bytes]') -> '_DT':
    """Record on an option's data the octets its Length declared.

    Args:
        data: The option's data, as its reader made it from its fields.
        octets: What :func:`declared_octets` returned for the option.

    Returns:
        ``data``, holding ``octets`` as ``__declared__`` where they are given, a
        key :attr:`Data.__included__ <pcapkit.protocols.data.Data.__included__>`
        lists, so that :meth:`Info.to_dict
        <pcapkit.corekit.infoclass.Info.to_dict>` carries it too.

    """
    if octets is not None:
        data.__update__([('__declared__', octets)])
    return data


def replay_declared(data: 'Any') -> 'Optional[bytes]':
    """Return the octets an option's data records its Length declared.

    Args:
        data: The option's data, or the :obj:`dict` of it.

    Returns:
        The ``__declared__`` octets :func:`keep_declared` recorded, which a
        protocol's maker writes in place of the option it would build from
        ``data``, so that the rebuild is byte-exact; :data:`None` where none are.

    """
    try:
        octets = data['__declared__']
    except (KeyError, TypeError):
        return None
    return octets if isinstance(octets, bytes) else None
