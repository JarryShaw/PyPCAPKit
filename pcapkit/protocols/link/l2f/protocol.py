# -*- coding: utf-8 -*-
"""L2F - Layer Two Forwarding Protocol
=========================================

.. module:: pcapkit.protocols.link.l2f.protocol

:mod:`pcapkit.protocols.link.l2f.protocol` contains
:class:`~pcapkit.protocols.link.l2f.protocol.L2F` only, which implements the extractor
for the Layer Two Forwarding Protocol (L2F) [*]_ as specified by :rfc:`2341`.

Its header shares the first word's low nibble with the L2TP family (:rfc:`2661#section-3.1`
reserves version ``1`` for it), as a three-bit ``Ver`` of ``1`` under the ``C`` bit,
so :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` reaches it at the nibbles ``1``
and ``9``. Its Sequence, Offset, Key and Checksum are present as ``S``, ``F``, ``K`` and
``C`` say (:rfc:`2341#section-4.2.2`):

.. list-table::
   :header-rows: 1

   * - Protocol
     - Payload
     - Read as
   * - ``L2F_PROTO``
     - a management message (:rfc:`2341#section-4.4`)
     - :attr:`~pcapkit.protocols.link.l2f.data.L2F.message`
   * - ``L2F_PPP``
     - a PPP frame (:rfc:`2341#section-4.1.1`)
     - :class:`~pcapkit.protocols.link.ppp.protocol.PPP`
   * - ``L2F_SLIP``
     - a SLIP frame (:rfc:`2341#section-4.1.2`)
     - :class:`~pcapkit.protocols.misc.raw.protocol.Raw`

The Checksum is the FCS-16 of :rfc:`1662` Appendix C over the packet, from the flags
to the end of its payload (:rfc:`2341#section-4.2.9`), as
:func:`~pcapkit.corekit.checksum.crc.crc16` computes it.

.. [*] https://en.wikipedia.org/wiki/Layer_2_Forwarding_Protocol

"""
from typing import TYPE_CHECKING, cast

from pcapkit.const.l2f.auth_type import AuthType as Enum_AuthType
from pcapkit.const.l2f.close_reason import CloseReason as Enum_CloseReason
from pcapkit.const.l2f.close_suboption import CloseSuboption as Enum_CloseSuboption
from pcapkit.const.l2f.conf_suboption import ConfSuboption as Enum_ConfSuboption
from pcapkit.const.l2f.message_type import MessageType as Enum_MessageType
from pcapkit.const.l2f.open_suboption import OpenSuboption as Enum_OpenSuboption
from pcapkit.const.l2f.protocol import Protocol as Enum_Protocol
from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.corekit.checksum.crc import crc16
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import (Algorithm, Checksum, Cover, compute_declared,
                                           verify_declared)
from pcapkit.corekit.schema.extent import keep_trailer
from pcapkit.corekit.schema.short_read import cut_on_its_own, field_cut
from pcapkit.protocols.link.l2f.const import (L2F_DIGEST_LENGTH, L2F_ECHO_LIMIT, L2F_ECHOES,
                                              L2F_PROTOCOLS, L2F_RESERVED, L2F_SUBOPTION_TYPES,
                                              L2F_SUBOPTIONS, L2F_VERSION)
from pcapkit.protocols.link.l2f.data import L2F as Data_L2F
from pcapkit.protocols.link.l2f.data import Flags as Data_Flags
from pcapkit.protocols.link.l2f.data import Message as Data_Message
from pcapkit.protocols.link.l2f.data import Suboption as Data_Suboption
from pcapkit.protocols.link.l2f.schema import L2F as Schema_L2F
from pcapkit.protocols.link.l2tp.protocol import L2TP
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.contextvars import rebuilding
from pcapkit.utilities.exceptions import ProtocolError, stacklevel
from pcapkit.utilities.warnings import ChecksumWarning, warn

if TYPE_CHECKING:
    from typing import Any, Iterable, Literal, Mapping, Optional

    from pcapkit.corekit.checksum.spec import Context
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['L2F']


def _verify(alias: 'str', data: 'bytes', field: 'int') -> 'ChecksumStatus':
    """Verify the checksum, the FCS-16 of :rfc:`1662` Appendix C (:rfc:`2341#section-4.2.9`).

    Args:
        alias: Protocol alias, to name in the warning.
        data: Octets the checksum covers.
        field: The Checksum field, as the header schema reads it, an :class:`int`.

    Returns:
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.VALID` if the
        field holds what :func:`~pcapkit.corekit.checksum.crc.crc16` computes,
        and :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.INVALID`
        otherwise.

    Warns:
        ChecksumWarning: If the checksum is
            :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.INVALID`,
            unless a payload is being rebuilt.

    """
    expected = crc16(data)
    if expected == field:
        return ChecksumStatus.VALID
    if not rebuilding.get():
        warn(f'{alias}: checksum {field:#06x} is wrong; {expected:#06x} expected',
             ChecksumWarning, stacklevel=stacklevel())
    return ChecksumStatus.INVALID


def _read_cover(layer: 'L2F', octets: 'bytes', schema: 'Schema_L2F',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover | ChecksumStatus':  # pylint: disable=unused-argument
    """Give the octets a parse verifies the checksum over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`
        with ``C`` clear, which leaves the field out;
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`
        where the data ends before the checksum does; otherwise the packet its
        Length counts.

    """
    if schema.checksum is None:
        return ChecksumStatus.NOT_COMPUTED
    if field_cut(schema):
        return ChecksumStatus.TRUNCATED
    return Cover(octets[:schema.length])


def _make_cover(layer: 'L2F', octets: 'bytes', schema: 'Schema_L2F',  # pylint: disable=unused-argument
                context: 'Context') -> 'Optional[Cover]':  # pylint: disable=unused-argument
    """Give the octets a construction computes the checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the packet built.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        :data:`None` with ``C`` clear, which leaves the field out; otherwise the
        packet built, from its flags to the end of its payload, whatever its
        Length says.

    """
    if schema.checksum is None:
        return None
    return Cover(octets[:len(octets) - 2 - len(schema.trailer)])


# NOTE: ``schema`` and ``data`` are explicit, as for ``L2TPv2``: the base declares none.
class L2F(L2TP[Data_L2F, Schema_L2F], schema=Schema_L2F, data=Data_L2F):
    """This class implements Layer Two Forwarding Protocol.

    It is dispatched from :attr:`UDP.__proto__
    <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>` at port 1701 by
    :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`, for a version nibble of ``1``
    or ``9``. It is not an earlier version of L2TP (:rfc:`2661#section-3.1`), so
    ``L2TPv1`` is only an alias in its :meth:`id`; its info is keyed ``l2tp``, as
    the base keys every member's on the port they share.

    A management message is read with its sub-options, each by the layout its message
    type gives it (:rfc:`2341#section-4.4`); the octets of a message type or a
    sub-option with none are kept as its ``data``.

    .. versionadded:: 1.12.0

    Note:
        The class subclasses :class:`~pcapkit.protocols.link.link.Link` and so
        reports ``layer == 'Link'``, as
        :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` does. See
        :doc:`/contributing/conventions/protocol-layer-placement`.

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the packet declares where ``C`` is set, the FCS-16 of :rfc:`1662`
    #: Appendix C over the packet its Length counts (:rfc:`2341#section-4.2.9`).
    __checksum__ = Checksum(field='checksum', algorithm=Algorithm(verify=_verify, compute=crc16),
                            read=_read_cover, make=_make_cover)

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Layer Two Forwarding Protocol"]':
        """Name of current protocol."""
        return 'Layer Two Forwarding Protocol'

    @property
    def alias(self) -> 'Literal["L2F"]':
        """Acronym of current protocol."""
        return 'L2F'

    @property
    def version(self) -> 'Literal[1]':
        """Version of current protocol.

        Always ``1``: :meth:`read` refuses a ``Ver`` other than ``1``
        (:rfc:`2341#section-4.2.3`).

        """
        return 1

    @property
    def length(self) -> 'int':
        """Header length of current protocol, with what the offset skips and the
        message of an ``L2F_PROTO`` packet."""
        return self._info.hdr_len

    @property
    def protocol(self) -> 'Enum_Protocol':
        """Protocol of the payload."""
        return self._info.protocol

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_L2F':  # pylint: disable=unused-argument
        """Read Layer Two Forwarding Protocol.

        Structure of an L2F packet [:rfc:`2341#section-4.2.2`], where a clear ``S``
        leaves out the Sequence, ``F`` the Offset, ``K`` the Key and ``C`` the
        Checksum:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |F|K|P|S|0|0|0|0|0|0|0|0|C| Ver |    Protocol   |Sequence (opt)|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Multiplex ID         |           Client ID           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |             Length            |       Offset (opt)            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Key (opt)                             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           +                             (payload)                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   L2F Checksum (optional)     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If ``Ver`` is not ``1``; if the Length is shorter than
                the header, or than what the Offset skips past it; or if a
                sub-option overruns its message, unless the capture cut it.
                Parsed on its own, a value the cut left as zero is the short
                read's (:issue:`2880`).

        Warns:
            ProtocolWarning: If a reserved bit is set; if the Protocol is not one
                :rfc:`2341#section-4.2.4` recognises; if an ``L2F_PROTO`` packet
                has ``S`` clear, or another protocol is on MID 0; or if a message
                breaks a rule of :rfc:`2341#section-4.4`, through
                :func:`~pcapkit.utilities.conformance.nonconforming`.
            ChecksumWarning: If the checksum is verified and wrong, unless a
                payload is being rebuilt.

        """
        schema = self.__header__
        _flag = schema.flags

        # NOTE: A Ver other than 1 is another member's layout (RFC 2661 Section 3.1).
        if not cut_on_its_own(schema, 'flags') and _flag['version'] != L2F_VERSION:
            raise ProtocolError(f'{self.alias}: invalid version: {_flag["version"]}')

        flags = Data_Flags(
            offset=bool(_flag['offset']),
            key=bool(_flag['key']),
            prio=bool(_flag['prio']),
            seq=bool(_flag['seq']),
            checksum=bool(_flag['checksum']),
            reserved=_flag['reserved'] << 4,
        )
        protocol = Enum_Protocol.get(schema.protocol)
        header = 9 + flags.seq + 2 * flags.offset + 4 * flags.key
        skipped = cast('int', schema.offset) if flags.offset else 0
        if not cut_on_its_own(schema, 'length'):
            if schema.length < header:
                raise ProtocolError(f'{self.alias}: invalid length: {schema.length}, shorter than '
                                    f'the {header}-octet header')
            if schema.length < header + skipped and not cut_on_its_own(schema, 'offset'):
                raise ProtocolError(f'{self.alias}: invalid offset: {skipped}, past the length {schema.length}')

        # NOTE: RFC 2341 Section 4.2.3 to 4.2.6 make each an illegal packet, which is read on.
        if flags.reserved and not cut_on_its_own(schema, 'flags'):
            nonconforming(f'{self.alias}: invalid reserved bits: {flags.reserved:#06x}, which must be zero')
        if not cut_on_its_own(schema, 'protocol'):
            if protocol not in L2F_PROTOCOLS:
                nonconforming(f'{self.alias}: invalid protocol: {schema.protocol}, which is illegal')
            elif protocol == Enum_Protocol.L2F_PROTO and not flags.seq:
                nonconforming(f'{self.alias}: invalid S bit: 0, which a management packet sets')
            if schema.mid == 0 and protocol != Enum_Protocol.L2F_PROTO and not cut_on_its_own(schema, 'mid'):
                nonconforming(f'{self.alias}: invalid MID: 0, which only management packets use')

        message = None  # type: Optional[Data_Message]
        body = max(schema.length - header - skipped, 0)
        if protocol == Enum_Protocol.L2F_PROTO:
            # NOTE: The octets captured, which a cut leaves short of the Length.
            octets = schema.__buffer__['message'][:body]
            message = self._read_message(octets, cut=len(octets) < body)
            if message is not None:
                self._check_message(message, schema.mid, flags, cut=len(octets) < body)

        l2f = Data_L2F(
            flags=flags,
            version=L2F_VERSION,
            protocol=protocol,
            sequence=schema.sequence if flags.seq else None,
            mid=schema.mid,
            clid=schema.clid,
            length=schema.length,
            offset=schema.offset if flags.offset else None,
            padding=schema.padding if flags.offset else None,
            key=schema.key if flags.key else None,
            message=message,
            checksum=schema.checksum if flags.checksum else None,
        )
        l2f.__update__([
            ('hdr_len', header + skipped + (body if protocol == Enum_Protocol.L2F_PROTO else 0)),
        ])
        # NOTE: No ``padded_to``: no link layer carries L2F, whose checksum is past its Len (#4323).
        keep_trailer(schema, l2f, alias=self.alias, length='Len')
        verify_declared(self, l2f)

        if protocol == Enum_Protocol.L2F_PROTO:
            return self._decode_next_layer(l2f, -1, 0)
        # NOTE: A PPP frame is dispatched as EtherType 0x880B is (RFC 2341 Section 4.1.1), as for
        # L2TPv2; SLIP and an illegal protocol are kept raw by the -1 sentinel.
        proto = Enum_EtherType.Point_to_Point_Protocol if protocol == Enum_Protocol.L2F_PPP else -1
        return self._decode_next_layer(l2f, proto, body)

    def make(self, *,
             version: 'Literal[1]' = 1,
             protocol: 'Enum_Protocol | int' = Enum_Protocol.L2F_PROTO,
             priority: 'bool' = False,
             reserved: 'int' = 0,
             sequence: 'Optional[int]' = None,
             sequence_present: 'Optional[bool]' = None,
             mid: 'int' = 0,
             clid: 'int' = 0,
             total_length: 'Optional[int]' = None,
             offset: 'Optional[int]' = None,
             padding: 'Optional[bytes]' = None,
             key: 'Optional[int]' = None,
             message: 'Optional[Data_Message | Mapping[str, Any]]' = None,
             checksum: 'Optional[int]' = None,
             checksum_present: 'Optional[bool]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_L2F':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        The presence of each optional field is inferred from whether its value is
        given, as for :meth:`GRE.make <pcapkit.protocols.link.gre.protocol.GRE.make>`:
        ``sequence`` sets ``S``, ``offset`` ``F``, ``key`` ``K`` and ``checksum``
        ``C``. ``S`` and ``C`` can be set without a value too, through
        ``sequence_present`` and ``checksum_present``.

        Args:
            version: L2F version, ``1``.
            protocol: Protocol of the payload.
            priority: Priority bit (``P``).
            reserved: Reserved bits 4 to 11 of the flags word, in their on-wire
                positions (i.e. within ``0x0FF0``).
            sequence: Sequence number; ``0`` where ``S`` is set without it.
            sequence_present: Whether ``S`` is set. When :data:`None`, it is if
                ``sequence`` is given or ``protocol`` is ``L2F_PROTO``, which
                :rfc:`2341#section-4.2.5` has set it.
            mid: Multiplex ID.
            clid: Client ID.
            total_length: Length, written as given; that of the header, what the
                offset skips and the payload when :data:`None`.
            offset: Payload offset; setting this also sets ``F``.
            padding: Octets the offset skips, zero-filled or cut to ``offset``
                octets; all zeros when :data:`None`.
            key: Packet key; setting this also sets ``K``.
            message: Management message of an ``L2F_PROTO`` packet, a mapping of
                its ``type``, ``suboptions`` and ``data`` as
                :class:`~pcapkit.protocols.link.l2f.data.Message` has them. A
                sub-option is a ``(type, value)`` pair or a mapping of its
                ``type`` and ``value``, as
                :class:`~pcapkit.protocols.link.l2f.data.Suboption` has them.
                :data:`None` for none.
            checksum: Checksum; setting this also sets ``C``. If :data:`None`
                with ``C`` set, computed over the packet when
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, zero
                when it is off.
            checksum_present: Whether ``C`` is set. When :data:`None`, it is if
                ``checksum`` is given.
            payload: Payload data, of a protocol other than ``L2F_PROTO``.
            trailer: Octets after the packet and its checksum; written as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not ``1``; if ``protocol`` is a name,
                or a code its field cannot carry; if ``reserved`` sets a bit
                outside ``0x0FF0``; if ``sequence``, ``checksum`` or ``padding``
                is given while its field is not present; if a field does not fit;
                if ``message`` is given for another protocol than
                ``L2F_PROTO``, or a payload for that one; or if a sub-option is
                given for a message type with none, or one its message type
                gives no layout.

        """
        if isinstance(version, bool) or version != L2F_VERSION:
            raise ProtocolError(f'{self.alias}: invalid version: {version!r}')
        protocol_ = self._make_index(protocol, Enum_Protocol, bits=8, name='protocol')
        management = protocol_ == Enum_Protocol.L2F_PROTO
        if self._make_uint(reserved, bits=16, name='reserved') & ~L2F_RESERVED:
            raise ProtocolError(f'{self.alias}: reserved bits outside {L2F_RESERVED:#06x}: {reserved:#06x}')

        if sequence_present is None:
            sequence_present = sequence is not None or management
        elif not sequence_present and sequence is not None:
            raise ProtocolError(f'{self.alias}: sequence given with sequence_present=False')
        if checksum_present is None:
            checksum_present = checksum is not None
        elif not checksum_present and checksum is not None:
            raise ProtocolError(f'{self.alias}: checksum given with checksum_present=False')
        if padding is not None and offset is None:
            raise ProtocolError(f'{self.alias}: padding given without offset')

        packed = payload if isinstance(payload, (bytes, bytearray)) else bytes(payload)
        if management:
            if packed:
                raise ProtocolError(f'{self.alias}: payload given, but an L2F_PROTO packet carries a message')
            body = b'' if message is None else self._make_message(message)
        elif message is not None:
            raise ProtocolError(f'{self.alias}: message given, but this packet carries none')
        else:
            body = packed

        skipped = 0 if offset is None else self._make_uint(offset, bits=16, name='offset')
        if total_length is None:
            total_length = 9 + sequence_present + 2 * (offset is not None) + 4 * (key is not None) + skipped + len(body)

        schema = Schema_L2F(
            flags={
                'offset': offset is not None,
                'key': key is not None,
                'prio': self._make_uint(priority, bits=1, name='priority'),
                'seq': bool(sequence_present),
                'reserved': reserved >> 4,
                'checksum': bool(checksum_present),
                'version': L2F_VERSION,
            },
            protocol=protocol_,
            sequence=self._make_uint(sequence or 0, bits=8, name='sequence') if sequence_present else None,
            mid=self._make_uint(mid, bits=16, name='mid'),
            clid=self._make_uint(clid, bits=16, name='clid'),
            length=self._make_uint(total_length, bits=16, name='total_length'),
            offset=None if offset is None else skipped,
            key=None if key is None else self._make_uint(key, bits=32, name='key'),
            padding=None if offset is None else (b'' if padding is None else padding),
            message=body if management else None,
            payload=b'' if management else payload,
            checksum=(0 if checksum is None else self._make_uint(checksum, bits=16, name='checksum'))
            if checksum_present else None,
            trailer=trailer,
        )
        compute_declared(self, schema, checksum)
        return schema

    @classmethod
    def id(cls) -> 'tuple[Literal["L2F"], Literal["L2TPv1"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol -- the canonical name first, then ``L2TPv1``,
            the alias the version nibble gives it, as
            :meth:`L2TPv2.id <pcapkit.protocols.link.l2tpv2.protocol.L2TPv2.id>`
            spells its own. ``L2TP`` is left out, as L2F is no version of it
            (:rfc:`2661#section-3.1`).

        """
        return ('L2F', 'L2TPv1')

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[16]':
        """Return an estimated length for the object.

        The longest header, as for
        :meth:`L2TPv2.__length_hint__ <pcapkit.protocols.link.l2tpv2.protocol.L2TPv2.__length_hint__>`:
        one with its Sequence, Offset and Key.

        """
        return 16

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_L2F') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        .. versionchanged:: 1.13.0

           A ``length`` absent from ``data`` is left for :meth:`make` to compute
           (:issue:`4083`).

        """
        return {
            'version': data.version,
            'protocol': data.protocol,
            'priority': data.flags.prio,
            'reserved': data.flags.reserved,
            'sequence': data.sequence,
            'sequence_present': data.flags.seq,
            'mid': data.mid,
            'clid': data.clid,
            # NOTE: As ``total_length``, since ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.get('length'),
            'offset': data.offset,
            'padding': data.padding,
            'key': data.key,
            'message': data.message,
            'checksum': data.checksum,
            'checksum_present': data.flags.checksum,
            'payload': cls._make_payload(data),
        }

    def _read_message(self, octets: 'bytes', *, cut: 'bool') -> 'Optional[Data_Message]':
        """Read a management message (:rfc:`2341#section-4.4`).

        Args:
            octets: Octets of the message captured.
            cut: Whether the capture cut the message short.

        Returns:
            The message, its sub-options read by the layout its type gives them;
            :data:`None` for a message with no octets.

        Raises:
            ProtocolError: If a sub-option overruns the message, unless ``cut``,
                which keeps it in ``data``.

        Warns:
            ProtocolWarning: If the message type is invalid, or a sub-option has no
                layout in it, which :rfc:`2341#section-4.4.1` makes the whole
                message invalid; their octets are kept in ``data``.

        """
        if not octets:
            return None
        type_ = Enum_MessageType.get(octets[0])
        table = L2F_SUBOPTIONS.get(type_)
        if table is None:
            if type_ not in L2F_ECHOES:
                nonconforming(f'{self.alias}: invalid message type: {octets[0]}')
            return Data_Message(type=type_, suboptions=(), data=octets[1:])

        namespace = L2F_SUBOPTION_TYPES[type_]
        suboptions = []  # type: list[Data_Suboption]
        offset = 1
        while offset < len(octets):
            code = namespace.get(octets[offset])
            if code not in table:
                nonconforming(f'{self.alias}: invalid {type_.name} sub-option: {int(code)}')
                break
            prefix, size = table[code]
            start = offset + 1 + prefix
            if prefix:
                size = int.from_bytes(octets[offset + 1:start], 'big')
            if start + size > len(octets):
                if cut:
                    break
                raise ProtocolError(f'{self.alias}: invalid {code.name}: {start + size - offset} octets, '
                                    f'past the {len(octets) - offset} left in the message')
            value = octets[start:start + size]  # type: Any
            if not prefix:
                value = int.from_bytes(value, 'big')
                if type_ == Enum_MessageType.L2F_OPEN and code == Enum_OpenSuboption.L2F_OPEN_TYPE:
                    value = Enum_AuthType.get(value)
                elif type_ == Enum_MessageType.L2F_CLOSE and code == Enum_CloseSuboption.L2F_CLOSE_WHY:
                    value = Enum_CloseReason.get(value)
            suboptions.append(Data_Suboption(type=code, value=value))
            offset = start + size
        return Data_Message(type=type_, suboptions=tuple(suboptions), data=octets[offset:])

    def _make_message(self, message: 'Data_Message | Mapping[str, Any]') -> 'bytes':
        """Make a management message.

        Args:
            message: The message, as :meth:`make` takes it.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If it has no ``type``, or ``type`` does not fit; if a
                sub-option is given for a message type with none, or is neither a
                pair nor a mapping, or has no layout in its message type; or if a
                value does not fit its layout.

        """
        if 'type' not in message:
            raise ProtocolError(f'{self.alias}: invalid message: no type in {message!r}')
        type_ = self._make_index(message['type'], Enum_MessageType, bits=8, name='message type')
        suboptions = message.get('suboptions') or ()  # type: Iterable[Any]
        data = message.get('data') or b''
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid message data: {data!r}')

        table = L2F_SUBOPTIONS.get(type_)
        octets = bytearray((int(type_),))
        for suboption in suboptions:
            if table is None:
                raise ProtocolError(f'{self.alias}: sub-option given, but {type_.name} carries none')
            if isinstance(suboption, tuple) and len(suboption) == 2:
                code, value = suboption
            elif hasattr(suboption, 'get') and 'type' in suboption and 'value' in suboption:
                code, value = suboption['type'], suboption['value']
            else:
                raise ProtocolError(f'{self.alias}: invalid sub-option: must be a (type, value) pair or a '
                                    f'mapping of its type and value, not {suboption!r}')
            code = self._make_uint(code, bits=8, name=f'{type_.name} sub-option')
            if code not in table:
                raise ProtocolError(f'{self.alias}: invalid {type_.name} sub-option: {code}, which has no '
                                    'layout; give its octets in data')
            name = L2F_SUBOPTION_TYPES[type_].get(code).name
            prefix, size = table[code]
            if prefix:
                if not isinstance(value, (bytes, bytearray)):
                    raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}')
                width = self._make_uint(len(value), bits=8 * prefix, name=f'{name} length')
                octets += bytes((code,)) + width.to_bytes(prefix, 'big') + bytes(value)
            else:
                octets += bytes((code,)) + self._make_uint(value, bits=8 * size, name=name).to_bytes(size, 'big')
        return bytes(octets) + bytes(data)

    def _check_message(self, message: 'Data_Message', mid: 'int', flags: 'Data_Flags', *, cut: 'bool') -> 'None':
        """Check a management message against the rules of :rfc:`2341#section-4.4`.

        Args:
            message: The message.
            mid: Multiplex ID of its packet.
            flags: Flags of its packet.
            cut: Whether the capture cut the message short.

        Warns:
            ProtocolWarning: Through
                :func:`~pcapkit.utilities.conformance.nonconforming`, once per rule
                broken.

        """
        type_ = message.type
        found = {int(suboption.type): suboption.value for suboption in message.suboptions}
        # NOTE: A sub-option it must carry may lie past the cut, or past one already found invalid.
        unread = cut or (type_ in L2F_SUBOPTIONS and bool(message.data))
        if type_ == Enum_MessageType.L2F_CONF:
            # NOTE: RFC 2341 Section 4.4.2 sends it on MID 0, without a key, with all three.
            if mid:
                nonconforming(f'{self.alias}: invalid MID: {mid}, where L2F_CONF is sent on 0')
            if flags.key:
                nonconforming(f'{self.alias}: invalid K bit: 1, where L2F_CONF carries no key')
            for code in Enum_ConfSuboption:
                if code not in found and not unread:
                    nonconforming(f'{self.alias}: L2F_CONF without {code.name}, which it must carry')
            for code in (Enum_ConfSuboption.L2F_CONF_NAME, Enum_ConfSuboption.L2F_CONF_CHAL):
                if code in found and not found[code]:
                    nonconforming(f'{self.alias}: invalid {code.name} length: 0, which must not be zero')
            clid = found.get(Enum_ConfSuboption.L2F_CONF_CLID)
            if clid is not None and (clid >> 16 or not clid):
                nonconforming(f'{self.alias}: invalid L2F_CONF_CLID: {clid:#010x}, which is a non-zero '
                              '16-bit value')
        elif type_ == Enum_MessageType.L2F_OPEN and not unread:
            if mid == 0:
                # NOTE: RFC 2341 Section 4.4.3: tunnel establishment carries the digest alone.
                resp = found.get(Enum_OpenSuboption.L2F_OPEN_RESP)
                if len(message.suboptions) != 1 or resp is None or len(resp) != L2F_DIGEST_LENGTH:
                    nonconforming(f'{self.alias}: invalid L2F_OPEN on MID 0, which carries an '
                                  f'L2F_OPEN_RESP of {L2F_DIGEST_LENGTH} octets alone')
            elif message.suboptions:
                # NOTE: RFC 2341 Section 4.4.4: a NAS's carries the type, and the name unless it is none.
                auth = found.get(Enum_OpenSuboption.L2F_OPEN_TYPE)
                if auth is None:
                    nonconforming(f'{self.alias}: L2F_OPEN without L2F_OPEN_TYPE, which it must carry')
                if Enum_OpenSuboption.L2F_OPEN_NAME not in found and auth != Enum_AuthType.PPP_None:
                    nonconforming(f'{self.alias}: L2F_OPEN without L2F_OPEN_NAME, which it must carry '
                                  'unless its authentication type is PPP_None')
        elif type_ in L2F_ECHOES:
            # NOTE: RFC 2341 Section 4.4.6, which the response sends back verbatim (Section 4.4.7).
            if mid:
                nonconforming(f'{self.alias}: invalid MID: {mid}, where {type_.name} is sent on 0')
            if len(message.data) > L2F_ECHO_LIMIT:
                nonconforming(f'{self.alias}: invalid {type_.name} payload: {len(message.data)} '
                              f'octets, past {L2F_ECHO_LIMIT}')
