# -*- coding: utf-8 -*-
"""VLAN - 802.1Q/802.1ad VLAN Tag Types
==========================================

.. module:: pcapkit.protocols.link.vlan.protocol

:mod:`pcapkit.protocols.link.vlan.protocol` contains
:class:`~pcapkit.protocols.link.vlan.protocol.VLAN` only, an abstract base class holding
the tag layout shared by every VLAN tag [*]_. The concrete tags live in
packages of their own: :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag` for the
802.1Q customer tag (``0x8100``) and :class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag`
for the 802.1ad service tag (``0x88A8``). The tag structure is described as
below, keyed as for a customer tag; a service tag's keys start ``s_tag`` instead:

======= ========= ====================== =============================
Octets      Bits        Name                    Description
======= ========= ====================== =============================
  0           0   ``c_tag.tci``             Tag Control Information
  0           0   ``c_tag.tci.pcp``         Priority Code Point
  0           3   ``c_tag.tci.dei``         Drop Eligible Indicator
  0           4   ``c_tag.tci.vid``         VLAN Identifier
  2          16   ``c_tag.type``            Length/Type
======= ========= ====================== =============================

Both tags have the same tag control information layout -- 3-bit PCP, 1-bit
DEI, 12-bit VID -- and differ only in the tag protocol identifier (TPID) that
selected them. The TPID is the EtherType field of the encapsulating header, not
part of the tag, so both classes share all parsing and construction code.

They are still distinct classes because 802.1ad *stacks* them: a Q-in-Q frame
carries a service tag whose next EtherType, ``0x8100``, selects a customer tag.
:attr:`~pcapkit.protocols.protocol.Protocol.info_name` -- ``s_tag`` against
``c_tag`` -- keeps the two apart in the parsed
:class:`~pcapkit.corekit.infoclass.Info`; one class bound at both EtherTypes
would nest one ``c_tag`` inside another.

Each tag has a package of its own, since a package holds one protocol class,
named after it (:issue:`2529`). This base is abstract and nothing dispatches to
it, so its :meth:`~pcapkit.protocols.protocol.Protocol.__index__` raises.

.. [*] https://en.wikipedia.org/wiki/IEEE_802.1Q

"""
from typing import TYPE_CHECKING

from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.const.vlan.priority_level import PriorityLevel as Enum_PriorityLevel
from pcapkit.corekit.const.ethernet_frame import ETHERNET_MIN_PAYLOAD_LEN, LENGTH_MAX
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.extent import keep_trailer
from pcapkit.corekit.schema.short_read import cut_at, keep_short_read
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.link.mimic import MIMIC_UNREGISTERED_ETHERTYPES
from pcapkit.protocols.link.vlan.data import TCI as Data_TCI
from pcapkit.protocols.link.vlan.data import VLAN as Data_VLAN
from pcapkit.protocols.link.vlan.mimic import MIMIC_RULES
from pcapkit.protocols.link.vlan.schema import TCI as Schema_TCI
from pcapkit.protocols.link.vlan.schema import VLAN as Schema_VLAN
from pcapkit.protocols.schema import Schema
from pcapkit.utilities.conformance import engine_verdict
from pcapkit.utilities.exceptions import ProtocolError, UnsupportedCall

if TYPE_CHECKING:
    from typing import IO, Any, Literal, NoReturn, Optional, Self, Type

    from pcapkit.protocols.link.vlan.schema import TCIType
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = ['VLAN']


class VLAN(Link[Data_VLAN, Schema_VLAN],  # pylint: disable=abstract-method
           schema=Schema_VLAN, data=Data_VLAN):
    """Abstract base class for 802.1Q/802.1ad VLAN tag types.

    The class implements the whole of the tag -- both parsing and construction --
    since the customer and service tags are byte-for-byte identical. What it
    deliberately leaves to its subclasses is only how the tag *names* itself:
    :attr:`~pcapkit.protocols.protocol.Protocol.name`,
    :attr:`~pcapkit.protocols.protocol.Protocol.alias` and
    :attr:`~pcapkit.protocols.protocol.Protocol.info_name`.

    It is abstract for the same reason :class:`~pcapkit.protocols.internet.ip.protocol.IP`
    is: :attr:`~pcapkit.protocols.protocol.Protocol.name` is declared
    abstract by :class:`~pcapkit.protocols.protocol.ProtocolBase` and is not
    defined here, so the class cannot be instantiated. Bind
    :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag` or
    :class:`~pcapkit.protocols.link.s_tag.protocol.S_Tag`, never this class.

    .. versionchanged:: 1.5.0

       Became an abstract base. The 802.1Q customer tag it implemented, with its
       ``name``, ``alias`` and ``info_name``, moved to
       :class:`~pcapkit.protocols.link.c_tag.protocol.C_Tag`.

    .. versionchanged:: 1.6.0

       ``pcp`` and ``type`` of :meth:`make` each take a member or an
       :class:`int` code, resolved with the enumeration's ``get``, and so does
       the ``pcp`` of its ``tci``; a name, a :obj:`bool`, or a code the field
       cannot carry raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`,
       rather than resolving against an enumeration inferred from the caller's
       frame or writing a different value (:issue:`2594`).

    .. versionremoved:: 1.6.0

       The ``pcp_default``, ``pcp_namespace``, ``pcp_reversed``,
       ``type_default``, ``type_namespace`` and ``type_reversed`` arguments of
       :meth:`make`; resolve a name with
       :meth:`~pcapkit.protocols.protocol.Protocol.resolve_index` first
       (:issue:`2594`).

    .. versionchanged:: 1.13.0

       Under the DPKT mimic, a ``type`` of ``0x2000`` is read as
       :class:`~pcapkit.protocols.application.cdp.protocol.CDP`, as DPKT reads
       it (:ref:`mimic-mode-cdp`).

       Its payload runs to the frame's end, or as far as a length gives (below),
       so a capture cut behind it is
       recorded on its data under every :envvar:`PCAPKIT_MIMIC` value, and its
       rebuild reads the frame as cut and counts the octets cut off on the wire,
       as its parse did (:issue:`4124`).

       A ``type`` up to ``0x05DC`` is a length, as Ethernet's Length/Type field
       is (:ieee:`802.3-2022` §3.2.6): the payload it bounds is dissected as
       :class:`~pcapkit.protocols.link.llc.protocol.LLC`, handed the pad as an
       EtherType's payload is, and the octets past it are kept as its
       ``trailer``, where it was kept raw with the rest of the frame; under the
       DPKT mimic it still is, as DPKT reads it (:ref:`mimic-mode-vlan`).
       :meth:`make` takes the ``trailer``, and refuses a length that is not
       that of its ``payload`` (:issue:`4424`).

       Under the Wireshark mimic, the payload such a length bounds in a
       customer tag is read as a Novell raw 802.3 frame's
       :class:`~pcapkit.protocols.internet.ipx.protocol.IPX` packet where it
       opens with ``0xFFFF``, as Wireshark reads it (:ref:`mimic-mode-vlan`,
       :issue:`4432`); a service tag's ``type`` up to ``0x05DC`` is an EtherType
       there, so its payload runs to the frame's end (:issue:`4439`).

       ``vid`` or ``dei`` of :meth:`make`, or that of its ``tci``, given a
       value its field cannot carry, or ``vid`` given a :obj:`bool`, raises
       :exc:`~pcapkit.utilities.exceptions.ProtocolError` naming the tag, where
       the field raised a :exc:`~pcapkit.utilities.exceptions.FieldValueError`,
       a bare :exc:`ValueError`, or, for :obj:`None`, a :exc:`TypeError`, and a
       :obj:`bool` ``vid`` was written as ``0`` or ``1``; ``dei`` still takes a
       :obj:`bool` (:issue:`4496`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def length(self) -> 'Literal[4]':
        """Header length of current protocol."""
        return 4

    @property
    def protocol(self) -> 'Enum_EtherType':
        """Name of next layer protocol."""
        return self._info.type

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["VLAN"], Literal["C_Tag"], Literal["S_Tag"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol -- the family name, then every tag in it, as
            :meth:`L2TP.id <pcapkit.protocols.link.l2tp.protocol.L2TP.id>` does for
            its own family. Note that unlike L2TP's versions, the two tags are
            *distinct protocols* rather than flavours of one, so each is its own
            canonical name; they carry ``VLAN`` only as a secondary alias.

        """
        return ('VLAN', 'C_Tag', 'S_Tag')

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_VLAN':
        """Read 802.1Q/802.1ad VLAN tag type.

        Structure of 802.1Q/802.1ad VLAN tag type [:ieee:`802.1Q-2018`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |              TCI              |                               |
           |-------------------------------|                               |
           |  P  |D|                       |             Type              |
           |  C  |E|          VID          |                               |
           |  P  |I|                       |                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Warns:
            TrailerWarning: For octets past the pad that brings the MAC client
                data to 46 octets, whatever the pad holds, but zero octets
                within ``padded_to``.

        .. versionchanged:: 1.13.0

           Warns of octets past the pad that brings the MAC client data to 46
           octets, as :class:`~pcapkit.utilities.warnings.TrailerWarning`
           (:issue:`4323`).

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        tci = schema.tci
        vlan = Data_VLAN(
            tci=Data_TCI(
                pcp=Enum_PriorityLevel.get(tci['pcp']),
                dei=bool(tci['dei']),
                vid=int(tci['vid']),
            ),
            type=schema.type,
        )

        # NOTE: Octets captured past a Length belong to this layer, as Ethernet keeps its own (#4424).
        keep_trailer(schema, vlan, alias=self.alias, length='Length/Type', padded_to=kwargs.get('padded_to'))

        # NOTE: A header the capture cut leaves a negative length, which keeps the next layer
        # raw however the cut left the Length/Type field, as for Ethernet (#1170).
        _type = schema.type
        remaining = length - self.length
        if _type <= LENGTH_MAX and remaining >= 0 and engine_verdict(MIMIC_RULES.length, self) is None:
            return self._decode_next_layer(vlan, _type, _type)
        return self._decode_next_layer(vlan, _type, remaining)

    def make(self, *,
             tci: 'Optional[Schema_TCI | TCIType]' = None,
             pcp: 'Enum_PriorityLevel | int' = Enum_PriorityLevel.BE,
             dei: 'bool' = False,
             vid: 'int' = 0,
             type: 'Enum_EtherType | int' = Enum_EtherType.Internet_Protocol_version_4,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_VLAN':
        """Make (construct) packet data.

        Args:
            tci: TCI field; its ``pcp``, ``dei`` and ``vid`` take the place of
                the arguments of those names when given.
            pcp: Priority Code Point (PCP) field.
            dei: Drop Eligible Indicator (DEI) field.
            vid: VLAN Identifier (VID) field.
            type: Length/Type: an EtherType, or, up to ``0x05DC``, the length
                of the payload, which it has to be but in a rebuild of a cut
                frame, or where the engine mimicked reads it as an EtherType
                (:ref:`mimic-mode-vlan`).
            payload: Payload field.
            trailer: Octets after the payload a length gives, such as the pad;
                written as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``pcp``, the ``pcp`` of ``tci``, or ``type`` is
                a name, a :obj:`bool`, or a member or code its field cannot
                carry; if ``vid`` or ``dei``, or that of ``tci``, is not an
                :class:`int` that fits in its field, 12 bits for ``vid`` and
                one for ``dei``, or ``vid`` is a :obj:`bool`; if a length is
                not that of ``payload``; or if ``trailer`` is given with no
                length to end the payload.

        """
        if tci is not None:
            pcp = tci['pcp']
            dei = tci['dei']  # type: ignore[assignment]
            vid = tci['vid']
        pcp_value = self._make_index(pcp, Enum_PriorityLevel, bits=3, name='PCP')
        dei_value = self._make_uint(dei, bits=1, name='DEI')
        vid_value = self._make_uint(vid, bits=12, name='VID')
        type_value = self._make_index(type, Enum_EtherType, bits=16, name='EtherType')

        # NOTE: A trailer reads back as payload unless a length ends the payload before it, and
        # another length moves octets between the two, unless a rebuild of a cut frame carries it.
        if type_value <= LENGTH_MAX and engine_verdict(MIMIC_RULES.length, self) is None:
            size = len(payload if isinstance(payload, (bytes, bytearray)) else bytes(payload))
            if type_value != size and cut_at(self) is None:
                raise ProtocolError(f'{self.alias}: length {int(type_value)} is not the {size} octet(s) of the payload')
        elif trailer:
            raise ProtocolError(f'{self.alias}: trailer given, but EtherType {type_value!r} gives no length')

        return Schema_VLAN(
            tci={
                'pcp': pcp_value,
                'dei': dei_value,
                'vid': vid_value,
            },
            type=type_value,
            payload=payload,
            trailer=trailer,
        )

    @classmethod
    def from_schema(cls, schema: 'Schema_VLAN | dict[str, Any]') -> 'Self':
        """Create protocol instance from schema.

        Args:
            schema: Protocol schema.

        Returns:
            Protocol instance; where the tag reads a Length/Type field up to
            ``0x05DC`` otherwise than a header schema unpacked with no tag does,
            as under the Wireshark mimic a service tag does, it reads the
            header's octets again as its parse would (:ref:`mimic-mode-vlan`,
            :issue:`4439`).

        """
        if not isinstance(schema, Schema):
            schema = cls.__schema__.from_dict(schema)
        if isinstance(schema, Schema_VLAN) and isinstance(schema.type, int) and schema.type <= LENGTH_MAX \
                and engine_verdict(MIMIC_RULES.length, cls) != engine_verdict(MIMIC_RULES.length, None):
            schema = cls.__schema__.unpack(bytes(schema), len(schema), {'__tag__': cls})  # type: ignore[call-arg,misc]
        return super().from_schema(schema)

    @classmethod
    def index_member(cls) -> 'NoReturn':
        """Registry member of the protocol.

        Raises:
            UnsupportedCall: This protocol has no registry entry.

        """
        raise UnsupportedCall(f'{cls.__name__!r} object cannot be interpreted as an integer')

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {
        # NOTE: A plain dict, so the keywords can be edited ahead of ``make`` (#4407).
        'tci': ('tci', lambda tci: None if tci is None else dict(tci)),
    }

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object."""
        return 4

    def __post_init__(self, file: 'IO[bytes] | bytes | None' = None,
                      length: 'int | None' = None, **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Notes:
            The tag's class reaches its header schema as ``__tag__``, since
            the TPID naming the tag decides how an engine reads its Length/Type
            field (:ref:`mimic-mode-vlan`, :issue:`4439`).

        """
        kwargs['__packet__'] = {**(kwargs.get('__packet__') or {}), '__tag__': type(self)}
        # NOTE: Link.__post_init__, inline, so a tag costs no frame more per layer it nests (#1610, #3081).
        super(Link, self).__post_init__(  # pylint: disable=bad-super-call
            file, length, **kwargs)  # type: ignore[arg-type]
        keep_short_read(self, length)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @beholder  # type: ignore[arg-type]
    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor.

        Arguments:
            proto: next layer protocol index, the ``type`` field
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack
                <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of next layer: :class:`~pcapkit.protocols.link.llc.protocol.LLC`
            where ``proto`` is a length but where the engine mimicked reads it
            as an EtherType, or the
            :class:`~pcapkit.protocols.internet.ipx.protocol.IPX` packet
            Wireshark reads there (:ref:`mimic-mode-vlan`), and otherwise the one
            :meth:`Link._import_ethertype
            <pcapkit.protocols.link.link.Link._import_ethertype>` imports for
            ``proto``.

        Note:
            It imports as :meth:`Link._import_ethertype
            <pcapkit.protocols.link.link.Link._import_ethertype>` does rather than
            calling it, as a tag that took a frame more would take one more per
            tag a parse nests (:issue:`3081`).

        """
        if TYPE_CHECKING:
            protocol: 'Type[ProtocolBase]'

        # NOTE: An LLC PDU is handed the pad as an EtherType's payload is, 46 octets, not 42 (#4323, #4424).
        if proto <= LENGTH_MAX and engine_verdict(MIMIC_RULES.length, self) is None:
            return self._import_llc(proto, length, packet=packet, padded_to=ETHERNET_MIN_PAYLOAD_LEN,
                                    site=MIMIC_RULES.client_data, args=(self,))

        file_ = self._get_payload()
        if length is None:
            length = len(file_)

        empty = self._empty_next_layer(file_, length)
        if empty is not None:
            protocol = empty
        elif self._sigterm:
            from pcapkit.protocols.misc.raw.protocol import \
                Raw as protocol  # isort: skip # pylint: disable=import-outside-toplevel
        elif proto in (engine_verdict(MIMIC_UNREGISTERED_ETHERTYPES.ethertype) or ()):
            protocol = ModuleDescriptor('pcapkit.protocols.application.cdp.protocol', 'CDP').klass
        else:
            protocol = self._lookup_next_layer(self.__proto__, proto)

        # NOTE: 46, not 42: a bridge inserting the tag keeps the untagged frame's pad (#4323).
        return self._parse_next_layer(protocol, file_, length, alias=proto, packet=packet,
                                      layer=self._exlayer, protocol=self._exproto,
                                      context=self._exctx, padded_to=ETHERNET_MIN_PAYLOAD_LEN)
