# -*- coding: utf-8 -*-
"""L2TPv3 - Layer Two Tunnelling Protocol version 3
======================================================

.. module:: pcapkit.protocols.link.l2tpv3.protocol

:mod:`pcapkit.protocols.link.l2tpv3.protocol` contains
:class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3`, which implements the extractor
for the Layer Two Tunnelling Protocol version 3 (L2TPv3) [*]_ as specified by
:rfc:`3931`, and :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3Context`, which
supplies what a data message does not carry. A message comes in one of four forms:

.. list-table::
   :header-rows: 1

   * - Form
     - Header
     - Specification
   * - Data over IP
     - Session ID, Cookie
     - :rfc:`3931#section-4.1.1.1`
   * - Control over IP
     - 32 zero bits, then the control header
     - :rfc:`3931#section-4.1.1.2`
   * - Data over UDP
     - ``T``, reserved bits, ``Ver``, Reserved, Session ID, Cookie
     - :rfc:`3931#section-4.1.2.1`
   * - Control over UDP
     - ``T``, ``L``, ``S``, reserved bits, ``Ver``, Length, Control
       Connection ID, Ns, Nr
     - :rfc:`3931#section-3.2.1`

A data message's Cookie and Default L2-Specific Sublayer (:rfc:`3931#section-4.6`)
follow the Session ID, as long as the session's control messages negotiated
(:rfc:`3931#section-5.4.4`), which :class:`L2TPv3Context` tells. Without one, a data
message has neither.

.. [*] https://en.wikipedia.org/wiki/Layer_2_Tunneling_Protocol

"""
from typing import TYPE_CHECKING, cast, overload

from pcapkit.const.l2tp.sublayer_type import SublayerType as Enum_SublayerType
from pcapkit.const.l2tp.type import Type as Enum_Type
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.context import ProtocolContext
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.link.l2tp.protocol import L2TP
from pcapkit.protocols.link.l2tpv3.const import (CONTROL_HEADER_LENGTH, CONTROL_RESERVED,
                                                 DATA_RESERVED, LENGTH_BIT, SEQUENCE_BIT)
from pcapkit.protocols.link.l2tpv3.data import Flags as Data_Flags
from pcapkit.protocols.link.l2tpv3.data import L2TPv3 as Data_L2TPv3
from pcapkit.protocols.link.l2tpv3.data import Sublayer as Data_Sublayer
from pcapkit.protocols.link.l2tpv3.schema import L2TPv3 as Schema_L2TPv3
from pcapkit.utilities import config
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Mapping, Optional, Type

    from typing_extensions import Literal

    from pcapkit.corekit.context import ContextRegistry
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.link.l2tpv3.schema import FlagsType, SublayerType
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['L2TPv3', 'L2TPv3Context']


def _check_layout(cookie_length: 'Any', sublayer: 'Any') -> 'Enum_SublayerType':
    """Check a session's Cookie length and L2-Specific Sublayer.

    Args:
        cookie_length: Cookie length, in octets.
        sublayer: L2-Specific Sublayer Type.

    Returns:
        The sublayer as its member.

    Raises:
        ProtocolError: If ``cookie_length`` is not ``0``, ``4`` or ``8``, as the
            Assigned Cookie AVP allows (:rfc:`3931#section-5.4.4`), or
            ``sublayer`` is not ``0`` or ``1``, the types :rfc:`3931` defines; the
            others are not dissected.

    """
    if isinstance(cookie_length, bool) or cookie_length not in (0, 4, 8):
        raise ProtocolError(f'L2TPv3: invalid cookie length: {cookie_length!r}')
    if isinstance(sublayer, bool) or not isinstance(sublayer, int) or sublayer not in (0, 1):
        raise ProtocolError(f'L2TPv3: invalid sublayer: {sublayer!r}')
    return Enum_SublayerType.get(sublayer)


class L2TPv3Context(ProtocolContext):
    """Cookie length and L2-Specific Sublayer of the sessions of :class:`L2TPv3` data messages.

    A data message carries neither: its Session ID alone gives them
    (:rfc:`3931#section-4.1`), as the Assigned Cookie and L2-Specific Sublayer AVPs
    of the session's control messages negotiated them (:rfc:`3931#section-5.4.4`).
    :class:`L2TPv3` reads them here, for the session registered under that ID, and
    otherwise from the defaults given. The AVPs are kept raw, so the caller
    registers each session.

    Args:
        cookie_length: Cookie length of a session not registered.
        sublayer: L2-Specific Sublayer Type of a session not registered.

    Raises:
        ProtocolError: If ``cookie_length`` is not ``0``, ``4`` or ``8``, or
            ``sublayer`` is not ``0`` (none) or ``1`` (the Default L2-Specific
            Sublayer).

    .. versionadded:: 1.12.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def cookie_length(self) -> 'int':
        """Cookie length of a session not registered."""
        return self.__cookie_length__

    @property
    def sublayer(self) -> 'Enum_SublayerType':
        """L2-Specific Sublayer Type of a session not registered."""
        return self.__sublayer__

    @property
    def sessions(self) -> 'dict[int, tuple[int, Enum_SublayerType]]':
        """Registered sessions, each Session ID to its Cookie length and sublayer."""
        return dict(self.__sessions__)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["L2TPv3"]]':
        """Index ID of the protocol this context applies to."""
        return ('L2TPv3',)

    def register(self, session_id: 'int', *, cookie_length: 'int' = 0,
                 sublayer: 'Enum_SublayerType | int' = 0) -> 'None':
        """Add a session, in place of one registered under the same ID.

        Args:
            session_id: Session ID.
            cookie_length: Cookie length.
            sublayer: L2-Specific Sublayer Type.

        Raises:
            ProtocolError: If ``session_id`` is not a non-zero 32-bit
                :class:`int` (:rfc:`3931#section-4.1`), or the others are as
                :class:`L2TPv3Context` refuses.

        """
        if isinstance(session_id, bool) or not isinstance(session_id, int) \
                or not 0 < session_id <= 0xFFFFFFFF:
            raise ProtocolError(f'L2TPv3: invalid Session ID: {session_id!r}')
        self.__sessions__[session_id] = (cookie_length, _check_layout(cookie_length, sublayer))

    def match(self, session_id: 'int') -> 'tuple[int, Enum_SublayerType]':
        """Find the Cookie length and L2-Specific Sublayer of a session.

        Args:
            session_id: Session ID of a data message.

        Returns:
            Those registered under ``session_id``, else the defaults.

        """
        return self.__sessions__.get(session_id, (self.__cookie_length__, self.__sublayer__))

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, *, cookie_length: 'int' = 0, sublayer: 'Enum_SublayerType | int' = 0) -> 'None':
        self.__sublayer__ = _check_layout(cookie_length, sublayer)
        self.__cookie_length__ = cookie_length
        self.__sessions__ = {}  # type: dict[int, tuple[int, Enum_SublayerType]]


# NOTE: ``schema`` and ``data`` are explicit, as for ``L2TPv2``: the base declares none.
class L2TPv3(L2TP[Data_L2TPv3, Schema_L2TPv3],
             schema=Schema_L2TPv3, data=Data_L2TPv3):
    """This class implements Layer Two Tunnelling Protocol version 3.

    It is dispatched from :attr:`Internet.__proto__
    <pcapkit.protocols.internet.internet.Internet.__proto__>` at IP protocol 115, and
    from :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
    at port 1701 by :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`, for a
    version nibble of ``3``. Over IP it is told so by the enclosing layer; parsed on its
    own, ``udp`` says which. :class:`L2TPv3Context` gives a data message's Cookie
    length and L2-Specific Sublayer.

    A control message's AVPs and a data message's tunnelled frame are kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`: what a session carries is its
    Pseudowire Type, which its control messages negotiated.

    .. versionadded:: 1.12.0

    Note:
        The class subclasses :class:`~pcapkit.protocols.link.link.Link` and so
        reports ``layer == 'Link'``, as
        :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` does. See
        :doc:`/contributing/conventions/protocol-layer-placement`.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Layer 2 Tunnelling Protocol version 3"]':
        """Name of current protocol."""
        return 'Layer 2 Tunnelling Protocol version 3'

    @property
    def alias(self) -> 'Literal["L2TPv3"]':
        """Acronym of current protocol."""
        return 'L2TPv3'

    @property
    def version(self) -> 'Literal[3]':
        """Version of current protocol.

        Always ``3``: :meth:`read` refuses a ``Ver`` other than ``3``, and a data
        message over IP carries none.

        """
        return 3

    @property
    def length(self) -> 'int':
        """Header length of current protocol."""
        return self._info.hdr_len

    @property
    def type(self) -> 'Enum_Type':
        """L2TP type."""
        return self._info.type

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_L2TPv3':  # pylint: disable=unused-argument
        """Read Layer Two Tunnelling Protocol version 3.

        Structure of an L2TPv3 control message header over UDP
        [:rfc:`3931#section-3.2.1`], which over IP 32 zero bits precede
        [:rfc:`3931#section-4.1.1.2`]. A clear ``L`` leaves out the Length, and a
        clear ``S`` Ns and Nr:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |T|L|x|x|S|x|x|x|x|x|x|x|  Ver  |             Length            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                     Control Connection ID                     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |               Ns              |               Nr              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Structure of an L2TPv3 data message header over UDP
        [:rfc:`3931#section-4.1.2.1`], whose first word over IP is absent
        [:rfc:`3931#section-4.1.1.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |T|x|x|x|x|x|x|x|x|x|x|x|  Ver  |          Reserved             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Session ID                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |               Cookie (optional, maximum 64 bits)...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                                                                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |x|S|x|x|x|x|x|x|  Sequence Number (Default L2-Specific Sublayer)|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If ``Ver`` is not ``3``, or if a control message's
                Length is shorter than its header. Parsed on its own, a value the
                cut left as zero is the short read's (:issue:`2880`).

        Warns:
            ProtocolWarning: If a control message has ``T``, ``L`` or ``S``
                clear, which it is then read by, or a data message over UDP has
                a Session ID of zero, through
                :func:`~pcapkit.utilities.conformance.nonconforming`; see
                :ref:`mimic-mode-l2tpv3`.

        """
        schema = self.__header__
        udp = schema.ip_session_id is None
        _flag = schema.flags
        control = bool(_flag is not None and _flag['type']) if udp else schema.ip_session_id == 0

        # NOTE: Any ``Ver`` but 3 is another layout (RFC 3931 Section 4.1.2.1), as for L2TPv2.
        if _flag is not None and not cut_on_its_own(schema, 'flags') and _flag['version'] != 3:
            raise ProtocolError(f'{self.alias}: invalid version: {_flag["version"]}')

        flags = None  # type: Optional[Data_Flags]
        header = 0
        if control:
            _flag = cast('FlagsType', _flag)
            flags = Data_Flags(
                type=Enum_Type(_flag['type']),
                len=bool(_flag['bits'] & LENGTH_BIT),
                seq=bool(_flag['bits'] & SEQUENCE_BIT),
            )
            header = CONTROL_HEADER_LENGTH - 2 * (not flags.len) - 4 * (not flags.seq)
            if flags.len and not cut_on_its_own(schema, 'length') and cast('int', schema.length) < header:
                raise ProtocolError(f'{self.alias}: invalid length: {schema.length}')
            # NOTE: RFC 3931 Section 3.2.1 has T, L and S set. A clear one is read by what it
            # says, as Wireshark and L2TPv2 read them; over IP the zero Session ID marks control.
            if not cut_on_its_own(schema, 'flags'):
                for name, bit in (('T', flags.type == Enum_Type.Control), ('L', flags.len), ('S', flags.seq)):
                    if not bit:
                        nonconforming(f'{self.alias}: invalid {name} bit: 0, which a control message sets',
                                      mimic='accept' if config.MIMIC == 'wireshark' else None)
        if udp and not control and not cut_on_its_own(schema, 'session_id') and schema.session_id == 0:
            nonconforming(f'{self.alias}: invalid Session ID: 0, which is reserved for control messages',
                          mimic='accept' if config.MIMIC == 'wireshark' else None)

        if _flag is None:
            reserved_bits = None
        else:
            word = (_flag['type'] << 15) | (_flag['bits'] << 4) | _flag['version']
            reserved_bits = word & (CONTROL_RESERVED if control else DATA_RESERVED)

        if control:
            session_id = None if udp else 0  # type: Optional[int]
            hdr_len = header + 4 * (not udp)
            sublayer = None  # type: Optional[Data_Sublayer]
        else:
            session_id = schema.session_id if udp else schema.ip_session_id
            _sub = schema.sublayer
            sublayer = None if _sub is None else Data_Sublayer(
                seq=bool(_sub['seq']),
                number=_sub['number'],
                flags=(_sub['bit_0'] << 7) | _sub['bits_2_7'],
            )
            hdr_len = 4 + 4 * udp + len(cast('bytes', schema.cookie)) + 4 * (sublayer is not None)

        l2tpv3 = Data_L2TPv3(
            udp=udp,
            type=Enum_Type(int(control)),
            flags=flags,
            version=3,
            reserved_bits=reserved_bits,
            length=schema.length if flags is not None and flags.len else None,
            ccid=schema.ccid if control else None,
            ns=schema.ns if flags is not None and flags.seq else None,
            nr=schema.nr if flags is not None and flags.seq else None,
            reserved=schema.reserved if udp and not control else None,
            session_id=session_id,
            cookie=None if control else schema.cookie,
            sublayer=sublayer,
        )
        l2tpv3.__update__([
            ('hdr_len', hdr_len),
        ])

        # NOTE: Octets captured past a control message's Length belong to this layer, as for
        # L2TPv2 (#1455); without a Length, the payload takes the rest.
        if schema.trailer:
            l2tpv3.__update__([
                ('trailer', schema.trailer),
            ])

        if flags is not None and flags.len:
            size = cast('int', schema.length) - header
        else:
            size = (length or len(self)) - hdr_len
        # NOTE: AVPs, and a frame of the Pseudowire Type the session negotiated, kept raw by the
        # -1 sentinel; an Ethernet pseudowire waits on Transparent Ethernet Bridging (#3111).
        return self._decode_next_layer(l2tpv3, -1, size)

    def make(self, *,
             version: 'Literal[3]' = 3,
             udp: 'bool' = True,
             type: 'Enum_Type | int' = Enum_Type.Data,  # pylint: disable=redefined-builtin
             flags: 'Optional[Data_Flags | Mapping[str, Any]]' = None,
             reserved_bits: 'int' = 0,
             total_length: 'Optional[int]' = None,
             ccid: 'Optional[int]' = None,
             ns: 'Optional[int]' = None,
             nr: 'Optional[int]' = None,
             reserved: 'Optional[int]' = None,
             session_id: 'Optional[int]' = None,
             cookie: 'Optional[bytes]' = None,
             sublayer: 'Optional[Data_Sublayer | Mapping[str, Any]]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_L2TPv3':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        ``udp`` and ``type`` pick the form, and a field the form does not carry must
        be left out; one it carries and the caller leaves out is written as zero.

        Args:
            version: L2TP version, ``3``.
            udp: Whether the message is over UDP, rather than directly over IP.
            type: L2TP type.
            flags: ``T``, ``L`` and ``S`` of a control message, a mapping of
                ``type``, ``len`` and ``seq`` as
                :class:`~pcapkit.protocols.link.l2tpv3.data.Flags` has them, each
                set where left out. A clear ``L`` leaves out the Length and a
                clear ``S`` Ns and Nr; :rfc:`3931#section-3.2.1` has all three
                set, so a clear one is refused unless the engine mimicked
                accepts it (:ref:`mimic-mode-l2tpv3`).
            reserved_bits: Reserved bits of the first word, in their on-wire
                positions: within ``0x37F0`` for a control message, ``0x7FF0`` for
                a data message over UDP, and none over IP.
            total_length: Length of a control message, counted from the ``T``
                bit, written as given; the real one when :data:`None`.
            ccid: Control Connection ID of a control message.
            ns: Sequence Number of a control message.
            nr: Next Sequence Number of a control message.
            reserved: Reserved field of a data message over UDP.
            session_id: Session ID of a data message; ``0`` or :data:`None` for a
                control message.
            cookie: Cookie of a data message, of 0, 4 or 8 octets.
            sublayer: Default L2-Specific Sublayer of a data message, a mapping
                of ``seq``, ``number`` and ``flags``, the bits other than ``S``
                in its first octet, as :class:`~pcapkit.protocols.link.l2tpv3.data.Sublayer`
                has them.
            payload: Payload data.
            trailer: Octets after a control message, outside its Length; written
                as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not ``3``; if ``udp`` is no
                :class:`bool`; if ``type`` is a name, or a member or code its
                one-bit field cannot carry; if a field is given that the form
                does not carry, or one is out of its range; if ``reserved_bits``
                sets a bit outside the form's; if ``flags`` clears ``T`` of a
                control message over UDP, which marks a data message; if a
                cookie is not 0, 4 or 8 octets; or if a data message over IP has
                a Session ID of zero, which marks a control message
                (:rfc:`3931#section-4.1.1.2`).

        """
        if isinstance(version, bool) or version != 3:
            raise ProtocolError(f'{self.alias}: invalid version: {version!r}')
        if not isinstance(udp, bool):
            raise ProtocolError(f'{self.alias}: invalid udp: {udp!r}')
        type_ = self._make_index(type, Enum_Type, bits=1, name='type')
        control = type_ == Enum_Type.Control
        bit_t = bit_l = bit_s = 0
        if control:
            chosen = {} if flags is None else flags
            bit_t = self._make_index(chosen.get('type', Enum_Type.Control), Enum_Type, bits=1, name='flags type')
            bit_l = self._make_uint(chosen.get('len', True), bits=1, name='flags len')
            bit_s = self._make_uint(chosen.get('seq', True), bits=1, name='flags seq')
            if udp and bit_t != Enum_Type.Control:
                raise ProtocolError(f'{self.alias}: invalid flags type: {int(bit_t)}, '
                                    'which over UDP marks a data message')

        for name, given, carried in (('flags', flags, control), ('total_length', total_length, bool(bit_l)),
                                     ('ccid', ccid, control), ('ns', ns, bool(bit_s)), ('nr', nr, bool(bit_s)),
                                     ('reserved', reserved, udp and not control),
                                     ('session_id', session_id or None, not control),
                                     ('cookie', cookie, not control), ('sublayer', sublayer, not control),
                                     ('trailer', trailer or None, control)):
            if given is not None and not carried:
                raise ProtocolError(f'{self.alias}: {name} given, but this message carries none')

        mask = CONTROL_RESERVED if control else (DATA_RESERVED if udp else 0)
        if self._make_uint(reserved_bits, bits=16, name='reserved_bits') & ~mask:
            raise ProtocolError(f'{self.alias}: reserved bits outside {mask:#06x}: {reserved_bits:#06x}')
        if control:
            reserved_bits |= (bit_t << 15) | ((LENGTH_BIT * bit_l | SEQUENCE_BIT * bit_s) << 4)
        word: 'FlagsType' = {
            'type': reserved_bits >> 15,
            'bits': (reserved_bits >> 4) & 0x7FF,
            'version': 3,
        }

        if control:
            if bit_l and total_length is None:
                total_length = CONTROL_HEADER_LENGTH - 4 * (not bit_s) + len(payload)
            return Schema_L2TPv3(
                ip_session_id=None if udp else 0,
                flags=word,
                length=self._make_uint(total_length, bits=16, name='total_length') if bit_l else None,
                reserved=None,
                ccid=self._make_uint(ccid or 0, bits=32, name='ccid'),
                ns=self._make_uint(ns or 0, bits=16, name='ns') if bit_s else None,
                nr=self._make_uint(nr or 0, bits=16, name='nr') if bit_s else None,
                session_id=None,
                cookie=None,
                sublayer=None,
                payload=payload,
                trailer=trailer,
            )

        session = self._make_uint(session_id or 0, bits=32, name='session_id')
        if not udp and not session:
            raise ProtocolError(f'{self.alias}: invalid Session ID: 0, which marks a control message over IP')
        if cookie is None:
            cookie = b''
        if not isinstance(cookie, bytes) or len(cookie) not in (0, 4, 8):
            raise ProtocolError(f'{self.alias}: invalid cookie: {cookie!r}')
        return Schema_L2TPv3(
            ip_session_id=None if udp else session,
            flags=word if udp else None,
            length=None,
            reserved=self._make_uint(reserved or 0, bits=16, name='reserved') if udp else None,
            ccid=None,
            ns=None,
            nr=None,
            session_id=session if udp else None,
            cookie=cookie,
            sublayer=None if sublayer is None else self._make_sublayer(sublayer),
            payload=payload,
            trailer=b'',
        )

    @classmethod
    def id(cls) -> 'tuple[Literal["L2TP"], Literal["L2TPv3"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol -- the canonical family name first, then
            this version's own label, as
            :meth:`L2TPv2.id <pcapkit.protocols.link.l2tpv2.protocol.L2TPv2.id>`
            has its own.

        """
        return ('L2TP', 'L2TPv3')

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ protocol numbers:
            :attr:`TransType.L2TP <pcapkit.const.reg.transtype.TransType.L2TP>`,
            IP protocol 115, which :attr:`Internet.__proto__
            <pcapkit.protocols.internet.internet.Internet.__proto__>` dispatches
            here (:ref:`registry-protocol-index`). UDP port 1701 names the
            family base, :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.L2TP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[20]':
        """Return an estimated length for the object.

        The longest form, as for
        :meth:`L2TPv2.__length_hint__ <pcapkit.protocols.link.l2tpv2.protocol.L2TPv2.__length_hint__>`:
        a data message over UDP with an 8-octet Cookie and the Default
        L2-Specific Sublayer.

        """
        return 20

    @overload  # pragma: no cover
    def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                 version: 'Optional[Literal[3]]' = ...,
                 udp: 'Optional[bool]' = ...,
                 layer: 'Optional[str]' = ...,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                 ) -> 'None': ...
    @overload  # pragma: no cover
    def __init__(self, *, version: 'Optional[Literal[3]]' = ...,
                 udp: 'Optional[bool]' = ...,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None': ...

    # NOTE: The ignore is the one on ``Protocol.__init__``, for ``**fields`` against ``/`` (#3081).
    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # type: ignore[misc] # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[3]]' = None,
                 udp: 'Optional[bool]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of L2TP, ``3``, as for :meth:`L2TP.__init__
                <pcapkit.protocols.link.l2tp.protocol.L2TP.__init__>`.
            udp: Whether the message is over UDP. When :obj:`None`, parsing, it
                is unless an IP layer carries it.
            layer: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            protocol: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            context: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            **fields: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.

        Raises:
            ProtocolError: If ``version`` is not this class's own, as for
                :meth:`L2TP.__init__ <pcapkit.protocols.link.l2tp.protocol.L2TP.__init__>`.

        """
        if file is NO_VALUE:
            # NOTE: ``version`` and ``udp`` are fields of ``make`` too.
            if version is not None:
                fields['version'] = version
            if udp is not None:
                fields['udp'] = udp
            self._construct(context, self._call_fields(length, layer, protocol, fields))
            return
        file = cast('IO[bytes] | bytes', file)
        if version is not None:
            type(self)._check_version(version)
        # NOTE: ``_parse``, inline, as for ``L2TP.__init__`` (#1610, #2840).
        keywords = self._start_parse(file, layer, protocol, context, {'udp': udp}, fields)
        self.__post_init__(file, length, **keywords)
        self._info.__update__(packet=self.packet.payload)

    def __post_init__(self, file: 'Optional[Any]' = None, length: 'Optional[int]' = None,
                      **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        The form and a data message's Cookie length and sublayer reach the schema
        in the packet context, as ``__udp__``, ``__cookie_length__`` and
        ``__sublayer__``: parsing, from ``udp`` and :class:`L2TPv3Context`;
        constructing, from the fields.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            udp (Optional[bool]): Parsing, whether the message is over UDP. When
                not given, it is unless an IP layer, which hands on its
                ``version``, carries it.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            :meth:`self.make <pcapkit.protocols.link.l2tpv3.protocol.L2TPv3.make>`
            for the construction arguments.

        """
        if file is None:
            udp = bool(kwargs.get('udp', True))
            layout = (len(kwargs.get('cookie') or b''), int(kwargs.get('sublayer') is not None))
        else:
            udp = kwargs.pop('udp', None)
            data = file if isinstance(file, bytes) else file.read(length)
            if udp is None:
                udp = kwargs.get('version') not in (4, 6)
            layout = self._session_layout(data if length is None else data[:length], bool(udp))
            file = data
        kwargs['__packet__'] = {**kwargs.get('__packet__', {}), '__udp__': bool(udp),
                                '__cookie_length__': layout[0], '__sublayer__': layout[1]}
        super().__post_init__(file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_L2TPv3') -> 'dict[str, Any]':  # type: ignore[override]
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
            'udp': data.udp,
            'type': data.type,
            'flags': data.flags,
            'reserved_bits': data.reserved_bits or 0,
            # NOTE: As ``total_length``, since ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.get('length'),
            'ccid': data.ccid,
            'ns': data.ns,
            'nr': data.nr,
            'reserved': data.reserved,
            'session_id': data.session_id,
            'cookie': data.cookie,
            'sublayer': data.sublayer,
            'payload': cls._make_payload(data),
            'trailer': data.get('trailer', b''),
        }

    def _make_sublayer(self, sublayer: 'Data_Sublayer | Mapping[str, Any]') -> 'SublayerType':
        """Make the Default L2-Specific Sublayer.

        Args:
            sublayer: The sublayer, as :meth:`make` takes it.

        Returns:
            The sublayer's subfields, as the schema has them.

        Raises:
            ProtocolError: If ``flags`` sets the ``S`` bit, which ``seq`` is, or a
                subfield is out of its range.

        """
        flags = self._make_uint(sublayer.get('flags', 0), bits=8, name='sublayer flags')
        if flags & 0x40:
            raise ProtocolError(f'{self.alias}: sublayer flags set the S bit: {flags:#04x}')
        return {
            'bit_0': flags >> 7,
            'seq': self._make_uint(sublayer['seq'], bits=1, name='sublayer seq'),
            'bits_2_7': flags & 0x3F,
            'number': self._make_uint(sublayer['number'], bits=24, name='sublayer number'),
        }

    def _session_layout(self, octets: 'bytes', udp: 'bool') -> 'tuple[int, int]':
        """The Cookie length and L2-Specific Sublayer of the data message in ``octets``.

        Args:
            octets: The message.
            udp: Whether it is over UDP.

        Returns:
            Those :class:`L2TPv3Context` gives for its Session ID, or none for a
            control message, one too short to hold its Session ID, or a parse
            given no such context.

        """
        context = self._get_context(L2TPv3Context)
        if context is None:
            return 0, 0
        if udp:
            if len(octets) < 8 or octets[0] & 0x80:
                return 0, 0
            session = int.from_bytes(octets[4:8], 'big')
        else:
            if len(octets) < 4:
                return 0, 0
            session = int.from_bytes(octets[:4], 'big')
            if session == 0:
                return 0, 0
        cookie_length, sublayer = context.match(session)
        return cookie_length, int(sublayer)
