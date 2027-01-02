# -*- coding: utf-8 -*-
"""Checksum Declarations
===========================

.. module:: pcapkit.corekit.checksum.spec

:mod:`pcapkit.corekit.checksum.spec` contains :class:`Checksum`, which a
protocol class declares as its ``__checksum__`` to name its checksum field, the
:class:`Algorithm` computing it, whether it covers the enclosing IP layer's
pseudo-header, the field values meaning it was not computed, and the hooks
giving the octets it covers from the :class:`Context` the enclosing layer hands
a parse or a construction.
:func:`verify_declared` and :func:`compute_declared` read that declaration. They
read :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY` and
:data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` for a declared checksum, so
every protocol declaring one honours both flags alike; the IP layers read them
only to gate their upper layer's call (:issue:`3945`). It imports
nothing from :mod:`pcapkit.protocols`, which builds on it (:issue:`2580`).

.. versionadded:: 1.13.0

"""
import dataclasses
import types
from enum import auto
from typing import TYPE_CHECKING, NamedTuple

from pcapkit.corekit.checksum.internet import (ChecksumStatus, compute_checksum, partial_checksum,
                                               verify_checksum, verify_message)
from pcapkit.corekit.enum import EnumLookup
from pcapkit.utilities import config
from pcapkit.utilities.compat import StrEnum
from pcapkit.utilities.conformance import Verdict

if TYPE_CHECKING:
    from typing import Any, Callable, Mapping, Optional, Union


__all__ = [
    'Algorithm', 'INTERNET', 'MESSAGE',
    'Context', 'Cover', 'Offload', 'Checksum',
    'verify_declared', 'compute_declared', 'no_ipv6_pseudo',
]


class Algorithm(NamedTuple):
    """A checksum algorithm, as a :class:`Checksum` declares it."""

    #: Verifies a checksum, given the alias to warn under, the octets covered, the
    #: field as the header schema reads it, :class:`bytes` or an :class:`int`, and
    #: the :attr:`Cover.options`, as
    #: :func:`~pcapkit.corekit.checksum.internet.verify_checksum` does a
    #: :class:`bytes` one.
    verify: 'Callable[..., ChecksumStatus]'
    #: Computes a checksum field as the header schema holds it, :class:`bytes` or
    #: an :class:`int`, given the octets covered and the :attr:`Cover.options`, as
    #: :func:`~pcapkit.corekit.checksum.internet.compute_checksum` does a
    #: :class:`bytes` one.
    compute: 'Callable[..., Union[bytes, int]]'


#: The one's-complement Internet checksum (:rfc:`1071`).
INTERNET = Algorithm(verify=verify_checksum, compute=compute_checksum)

#: The Internet checksum of a message covering itself alone, as ICMP's. Its
#: verification gives :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
#: in an IP fragment, and covers the octets the capture cut off the frame, see
#: :func:`~pcapkit.corekit.checksum.internet.verify_message`.
MESSAGE = Algorithm(verify=verify_message, compute=compute_checksum)


class Context(NamedTuple):
    """What the enclosing layer hands a parse or a construction of a declaring layer.

    An IP fragment and the octets a capture cut off the frame reach
    :data:`MESSAGE` through the context variables the IP layer and the frame
    set, as for :func:`~pcapkit.corekit.checksum.internet.verify_message`.

    """

    #: Pseudo-header of the enclosing IP layer, an
    #: :class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo`
    #: carrying the upper-layer length it gives; :data:`None` where it gives none.
    pseudo: 'Any' = None
    #: Octets the enclosing layer gives the layer; :data:`None` where it gives none.
    length: 'Optional[int]' = None

    def prefix(self, length: 'Optional[int]' = None) -> 'bytes':
        """Octets of :attr:`pseudo`, carrying ``length`` as its upper-layer length.

        Made anew where it carries another, as
        :func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.pseudo_header`
        makes them.

        Args:
            length: Upper-layer length; the one :attr:`pseudo` carries where
                :data:`None`.

        Returns:
            Octets of the pseudo-header.

        Raises:
            FieldValueError: If ``length`` does not fit the length field.

        """
        pseudo = self.pseudo
        if length is None or pseudo.info.len == length:
            return pseudo.data
        # NOTE: By the pseudo-header's own class, as pseudo_header makes it, so that nothing is
        # imported from pcapkit.protocols (#2580).
        made = type(pseudo).from_fields(  # pylint: disable=no-member
            src=pseudo.src, dst=pseudo.dst, protocol=pseudo.protocol, upper_length=length, zero=pseudo.info.zero)
        return made.data


class Offload(EnumLookup, StrEnum):
    """A field value checksum offload leaves on the sending host, see :attr:`Checksum.offload`.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, as every non-registry
    enumeration is (:issue:`877`).

    """

    #: All zeros.
    ZERO = auto()
    #: The sum of the pseudo-header alone, for the interface to finish, see
    #: :func:`~pcapkit.corekit.checksum.internet.partial_checksum`.
    PARTIAL = auto()


class Cover(NamedTuple):
    """What a :class:`Checksum` hook hands its :class:`Algorithm`."""

    #: Octets the checksum covers, the field as read on a parse and zeroed on a
    #: construction.
    data: 'bytes'
    #: Keyword arguments for the algorithm, over those a pseudo-header gives, see
    #: :attr:`Checksum.pseudo`.
    options: 'Mapping[str, Any]' = types.MappingProxyType({})
    #: Name the algorithm warns under; the layer's alias where :data:`None`.
    alias: 'Optional[str]' = None


@dataclasses.dataclass(frozen=True)
class Checksum:
    """The checksum a protocol class declares as its ``__checksum__``.

    The class's :meth:`~pcapkit.protocols.protocol.Protocol.read` hands what it
    parsed to :func:`verify_declared`, and its
    :meth:`~pcapkit.protocols.protocol.Protocol.make` the header it built to
    :func:`compute_declared`. Each hook is given the layer, its octets (those
    parsed, or those of the header built), its header schema and the
    :class:`Context`, and may read anything of them.

    """

    #: Name of the header schema's field holding the checksum.
    field: 'str'
    #: Algorithm computing and verifying the checksum.
    algorithm: 'Algorithm' = INTERNET
    #: Whether the checksum covers the enclosing IP layer's pseudo-header. Unless a
    #: hook's :attr:`Cover.options` give them, a parse covers the ``length`` the
    #: pseudo-header carries, and either takes as ``prefix`` the pseudo-header
    #: carrying the length covered, see :meth:`Context.prefix`. A parse handed
    #: none records
    #: :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
    #: and a construction handed none leaves the checksum to the IP layer.
    pseudo: 'bool' = False
    #: Whether an all-zero field means that no checksum was sent, as UDP's
    #: (:rfc:`768`) and RSVP's (:rfc:`2205#section-3.1.1`), so that a construction
    #: sends a computed zero as all ones. A parse records such a field as
    #: :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`;
    #: over a pseudo-header, an IPv4 one alone, as IPv6 makes the checksum
    #: mandatory (:rfc:`8200#section-8.1`).
    absent: 'bool' = False
    #: Field values checksum offload leaves on the sending host, which a parse
    #: records as
    #: :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`
    #: unless the checksum is right.
    offload: 'tuple[Offload, ...]' = ()
    #: Gives what a parse verifies, or the status it records instead; all the
    #: octets parsed where :data:`None`.
    read: 'Optional[Callable[[Any, bytes, Any, Context], Union[Cover, ChecksumStatus]]]' = None
    #: Gives what a construction computes, or :data:`None` where it computes
    #: none; all the octets of the header built where :data:`None`.
    make: 'Optional[Callable[[Any, bytes, Any, Context], Optional[Cover]]]' = None


def verify_declared(layer: 'Any', info: 'Any', context: 'Context' = Context(), *,
                    spec: 'Optional[Checksum]' = None, octets: 'Optional[bytes]' = None,
                    schema: 'Any' = None) -> 'None':
    """Record on ``info`` the outcome of verifying the checksum ``layer`` declares.

    Only under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, as
    ``checksum_status``.

    Args:
        layer: Layer being parsed.
        info: Data model to record on.
        context: What the enclosing layer handed the parse.
        spec: Declaration to verify, as one a structure inside the layer makes;
            the layer's ``__checksum__`` where :data:`None`.
        octets: Octets the declaration covers; the layer's own where :data:`None`.
        schema: Schema holding the field; the layer's header where :data:`None`.

    Warns:
        ChecksumWarning: If the checksum is wrong, as the :class:`Algorithm` or
            the :attr:`Checksum.read` hook warns.

    """
    if not config.CHECKSUM_VERIFY:
        return
    if spec is None:
        spec = layer.__checksum__
    schema = layer.__header__ if schema is None else schema
    octets = layer._data if octets is None else octets  # pylint: disable=protected-access

    if spec.pseudo and context.pseudo is None:
        status = ChecksumStatus.NO_PSEUDO_HEADER
    else:
        cover = Cover(octets) if spec.read is None else spec.read(layer, octets, schema, context)
        if isinstance(cover, ChecksumStatus):
            status = cover
        else:
            options = dict(cover.options)
            field = getattr(schema, spec.field)
            if spec.pseudo:
                options.setdefault('length', context.pseudo.info.len)
                if 'prefix' not in options:
                    options['prefix'] = context.prefix(options['length'])
            if spec.absent and (not spec.pseudo or context.pseudo.version == 4):
                options.setdefault('absent', bytes(len(field)))
            if spec.offload:
                options.setdefault('offload', tuple(
                    partial_checksum(options.get('prefix', b'')) if kind is Offload.PARTIAL else bytes(len(field))
                    for kind in spec.offload
                ))
            status = spec.algorithm.verify(layer.alias if cover.alias is None else cover.alias, cover.data,
                                           field, **options)
    info.__update__([
        ('checksum_status', status),
    ])


def compute_declared(layer: 'Any', schema: 'Any', checksum: 'Optional[bytes]',
                     context: 'Context' = Context(), *, spec: 'Optional[Checksum]' = None) -> 'None':
    """Fill in the checksum ``layer`` declares on the header its ``make()`` built.

    Only where ``make()`` was given no checksum and
    :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on; otherwise the field
    keeps what ``make()`` wrote, the checksum given or zeros. A checksum covering
    a pseudo-header that ``context`` lacks is left pending, as
    ``layer._checksum_pending``, for the IP layer to compute, see
    :func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.compute_upper`.

    Args:
        layer: Layer being constructed.
        schema: Schema ``make()`` built, holding the field.
        checksum: Checksum ``make()`` was given.
        context: What the enclosing layer handed the construction.
        spec: Declaration to compute, as :func:`verify_declared` takes it.

    """
    if spec is None:
        spec = layer.__checksum__
    wanted = checksum is None and config.CHECKSUM_COMPUTE
    if spec.pseudo:
        layer._checksum_pending = wanted and context.pseudo is None  # pylint: disable=protected-access
        wanted = wanted and context.pseudo is not None
    if not wanted:
        return

    octets = schema.pack()
    cover = Cover(octets) if spec.make is None else spec.make(layer, octets, schema, context)
    if cover is not None:
        options = dict(cover.options)
        if spec.pseudo and 'prefix' not in options:
            options['prefix'] = context.prefix(len(cover.data))
        if spec.absent:
            options.setdefault('nonzero', True)
        setattr(schema, spec.field, spec.algorithm.compute(cover.data, **options))


def no_ipv6_pseudo(context: 'Context', *, verdict: 'Verdict | None' = None) -> 'bool':
    """Whether ``context`` lacks the pseudo-header of a checksum defined over IPv6's alone.

    As ICMPv6's (:rfc:`4443#section-2.3`) and OSPFv3's
    (:rfc:`5340#appendix-A.3.1`) are, so that its :attr:`Checksum.read` hook
    records :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
    and its :attr:`Checksum.make` hook computes none.

    Args:
        context: What the enclosing layer handed the layer.
        verdict: What the engine mimicked does with IPv4's pseudo-header in
            place of IPv6's, as
            :func:`~pcapkit.utilities.conformance.engine_verdict` gives it for
            the protocol's site.

    Returns:
        Whether the pseudo-header is IPv4's, unless ``verdict`` is
        ``'accept'``, as Wireshark's dissectors sum the IPv4 addresses in its
        place (:issue:`4160`, :issue:`4175`).

    """
    return context.pseudo.version != 6 and verdict != Verdict.ACCEPT
