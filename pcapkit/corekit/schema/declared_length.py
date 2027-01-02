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
(:issue:`3398`). Parsed on its own, TCP and IPv4 keep so the octets captured of
an option the data ends inside, and DCCP those of one it ends before the Length
of (:issue:`3830`, :issue:`3832`). A maker writes those octets through
:func:`check_declared`, which refuses, on a construction, octets that read as
other fields than the data's, under every :envvar:`PCAPKIT_MIMIC` value
(:issue:`3519`). It is one of the :mod:`pcapkit.corekit.schema` helpers shared
across the schema layer, not part of the header schema framework in
:mod:`pcapkit.protocols.schema`; see :ref:`utilities-or-corekit`.

.. versionadded:: 1.10.0

"""
from __future__ import annotations

import collections.abc
import struct
from typing import TYPE_CHECKING, cast

from pcapkit.utilities.compat import scoped_set
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import BaseError, ProtocolError
from pcapkit.utilities.warnings import hold_warnings

if TYPE_CHECKING:
    from typing import Any, Callable, Collection, Optional, TypeVar

    from pcapkit.protocols.data import Data
    from pcapkit.protocols.schema import Schema

    _DT = TypeVar('_DT', bound=Data)

__all__ = ['declared_octets', 'keep_declared', 'replay_declared', 'check_declared']


def declared_octets(option: Schema, measure: Callable[[Any], int]) -> Optional[bytes]:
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
        (:issue:`3296`). An option a capture cut after its Length, read within
        it, holds an empty ``__remainder__``, so its octets are those read
        (:issue:`3871`). :data:`None` for an option whose fields take its
        Length, and for any other a capture cut, which the protocol's reader
        handles as a cut (:issue:`2694`).

    .. versionchanged:: 1.12.1

       Gives the octets read of an option a capture cut after its Length, read
       within it (:issue:`3871`).

    """
    record = option.__dict__
    if '__remainder__' in record:
        return bytes(option) + cast('bytes', record['__remainder__'])
    if '__short_read__' in record and measure(option) == sum(map(len, option.__buffer__.values())):
        return bytes(option)
    if record.get('__fields_framed__'):
        return b''.join(option.__buffer__.values())
    return None


def keep_declared(data: _DT, octets: Optional[bytes]) -> _DT:
    """Record on an option's data the octets its Length declared.

    Args:
        data: The option's data, as its reader made it from its fields.
        octets: What :func:`declared_octets` returned for the option, or the
            octets captured of one the data ends inside.

    Returns:
        ``data``, holding ``octets`` as ``__declared__`` where they are given, a
        key :attr:`Data.__included__ <pcapkit.protocols.data.Data.__included__>`
        lists, so that :meth:`Info.to_dict
        <pcapkit.corekit.infoclass.Info.to_dict>` carries it too.

    """
    if octets is not None:
        data.__update__([('__declared__', octets)])
    return data


def replay_declared(data: Any) -> Optional[bytes]:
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


def check_declared(data: Any, where: str, reread: Callable[[bytes], Any],
                   rebuild: Callable[..., bytes], *,
                   outside: Collection[str] = ()) -> Optional[bytes]:
    """Return the octets an option's data records its Length declared, checked on a construction.

    A rebuild of parsed data writes them as :func:`replay_declared` returns them.
    On a construction, as :data:`~pcapkit.utilities.contextvars.constructing`
    tells, they are read again first, as a parse reads them, its warnings
    dropped, and refused unless they hold one whole option whose fields are
    ``data``'s, no more and no fewer, under every :envvar:`PCAPKIT_MIMIC` value
    (:issue:`3519`), since a hand-set ``__declared__`` would otherwise drop
    those fields silently.

    Args:
        data: The option's data, or the :obj:`dict` of it, as the maker is given it.
        where: The protocol's alias and the option's code, as
            ``'TCP: [OptNo 2]'``, leading a message.
        reread: Reads octets as the protocol's reader reads such an option,
            returning its data, or :data:`None` where they read as none.
        rebuild: Makes the octets of an option's data, as the maker does.
        outside: Fields the octets do not hold, as the header fields around
            them or an outcome of the protocol, which are not compared.

    Returns:
        What :func:`replay_declared` returns for ``data``.

    Raises:
        ProtocolError: On a construction, if the octets read as no option; as
            one lacking a field of ``data``, reading one otherwise, or holding
            one ``data`` lacks, as a non-zero padding; or as one holding other
            octets than them, as its own ``__declared__`` or ``rebuild`` gives
            them.

    .. versionadded:: 1.10.0

    """
    octets = replay_declared(data)
    if octets is None or constructing.get() != 'fields':
        return octets

    with scoped_set(constructing, None):
        with hold_warnings() as held:
            held.discard = True
            try:
                read = reread(octets)
            except (BaseError, struct.error) as error:
                raise ProtocolError(f'{where} __declared__ {octets.hex()} fails to read: {error}') from error

            # NOTE: A rebuild writes them in place of the fields, so a construction holds them to the fields (#3519).
            if not isinstance(read, collections.abc.Mapping):
                raise ProtocolError(f'{where} __declared__ {octets.hex()} reads as no item')
            for key, value in data.items():
                if key.startswith('__') and key.endswith('__') or key in outside:
                    continue
                if key not in read:
                    raise ProtocolError(f'{where} __declared__ {octets.hex()} reads no {key}, given {value!r}')
                if read[key] != value:
                    raise ProtocolError(f'{where} __declared__ {octets.hex()} reads {key} as {read[key]!r}, '
                                        f'not the {value!r} given')
            for key, value in read.items():
                if key.startswith('__') and key.endswith('__') or key in outside or key in data:
                    continue
                raise ProtocolError(f'{where} __declared__ {octets.hex()} reads {key} as {value!r}, none given')

            whole = replay_declared(read)
            if whole is None:
                whole = rebuild(read)

    if whole != octets:
        raise ProtocolError(f'{where} __declared__ {octets.hex()} rebuilds as {whole.hex()}')
    return octets
