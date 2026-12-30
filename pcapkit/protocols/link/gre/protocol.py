# -*- coding: utf-8 -*-
"""GRE - Generic Routing Encapsulation
=========================================

.. module:: pcapkit.protocols.link.gre.protocol

:mod:`pcapkit.protocols.link.gre.protocol` contains
:class:`~pcapkit.protocols.link.gre.protocol.GRE` only, which implements the extractor
for the Generic Routing Encapsulation base header [:rfc:`2784`] plus the
optional Key and Sequence Number extensions [:rfc:`2890`]. It is reached
through IP protocol number 47 behind any layer sharing
:attr:`Internet.__proto__ <pcapkit.protocols.internet.internet.Internet.__proto__>`,
IPv4 and IPv6 among them, and on a
``LINKTYPE_LINUX_SLL``/``LINKTYPE_LINUX_SLL2`` capture whose ``arphrd_type``
is ``ARPHRD_IPGRE`` or ``ARPHRD_IP6GRE``; see
:attr:`LinuxSLL.__proto__ <pcapkit.protocols.link.linux_sll.protocol.LinuxSLL.__proto__>`.
The two names differ only in the tunnel's outer IP version; the GRE framing is
the same.

Structure, the base header plus every optional field (:rfc:`2784` section
2.1, :rfc:`2890` section 2):

.. code-block:: text

    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |C| |K|S| Reserved0       | Ver |         Protocol Type         |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |      Checksum (optional)      |       Reserved1 (optional)    |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                         Key (optional)                        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                 Sequence Number (optional)                    |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

``C`` gates the Checksum/Reserved1 pair, ``K`` gates the Key field and ``S``
gates the Sequence Number field, each independently, so the header is 4, 8,
12 or 16 octets. ``Ver`` is :rfc:`2784`'s 3-bit Version Number, which MUST be
``0``. The Protocol Type field is an EtherType selecting the payload, resolved
through :attr:`Link.__proto__ <pcapkit.protocols.link.link.Link.__proto__>` as
:class:`~pcapkit.protocols.link.vlan.protocol.VLAN` resolves its ``type`` field,
so this class keeps no registry of its own.

Scope
-----

Only the framing above is dissected. The Key and Sequence Number fields are
recorded but not interpreted: their meaning is a matter for the tunnel
endpoints. The Checksum, when ``C`` is set, covers the header and the payload
with no pseudo-header (:rfc:`2784#section-2.5`);
:meth:`~pcapkit.protocols.link.gre.protocol.GRE.read` verifies it and
:meth:`~pcapkit.protocols.link.gre.protocol.GRE.make` computes it
(:issue:`2618`). RFC 2637's Enhanced GRE (version 1, used by PPTP) has an
incompatible layout -- a Key field split into Payload Length and Call ID, and
an optional Acknowledgment Number -- so :meth:`read` refuses any nonzero
version rather than misreading it as RFC 2784/2890 GRE. It refuses Routing
Present (bit 1, :rfc:`1701`) set, and with :envvar:`PCAPKIT_MIMIC` unset bits 4
and 5 too, as :rfc:`2784#section-2.3` has a receiver discard them; under an
engine, Acknowledgment Present (bit 8, :rfc:`2637`) too where that engine reads
an Acknowledgment Number, and under ``scapy`` a header at Protocol Type
``0x880B`` that Scapy reads as :rfc:`2637`'s layout (:ref:`mimic-mode-gre`).

.. versionadded:: 1.6.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.checksum.internet import ChecksumStatus, internet_checksum
from pcapkit.corekit.checksum.spec import (MESSAGE, Algorithm, Checksum, Context, Cover,
                                           compute_declared, verify_declared)
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import field_cut
from pcapkit.corekit.schema.value_rules import check_rules
from pcapkit.protocols.link.gre.data import GRE as Data_GRE
from pcapkit.protocols.link.gre.mimic import MIMIC_RULES
from pcapkit.protocols.link.gre.schema import GRE as Schema_GRE
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.link.mimic import MIMIC_UNREGISTERED_ETHERTYPES
from pcapkit.utilities.conformance import engine_verdict, report
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Literal, Optional, Type

    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['GRE']


def _verify(alias: 'str', data: 'bytes', field: 'int', **options: 'Any') -> 'ChecksumStatus':
    """Verify the checksum as :data:`~pcapkit.corekit.checksum.spec.MESSAGE` does.

    Args:
        alias: Protocol alias, to name in the warning.
        data: Octets the checksum covers, the checksum field included.
        field: The Checksum field, as the header schema reads it, an :class:`int`.
        **options: The :attr:`~pcapkit.corekit.checksum.spec.Cover.options`.

    Returns:
        What :func:`~pcapkit.corekit.checksum.internet.verify_message` gives
        for the field's two octets.

    """
    return MESSAGE.verify(alias, data, field.to_bytes(2, 'big'), **options)


def _read_cover(layer: 'GRE', octets: 'bytes', schema: 'Schema_GRE',  # pylint: disable=unused-argument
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
        where the data ends inside the header, part of what the checksum covers
        uncaptured (:issue:`2689`); otherwise the message to the length the
        enclosing layer gives it, which
        :func:`~pcapkit.corekit.checksum.internet.verify_message` extends by what
        the capture cut off the frame (:issue:`2653`).

    """
    if schema.checksum is None:
        return ChecksumStatus.NOT_COMPUTED
    if field_cut(schema):
        return ChecksumStatus.TRUNCATED
    return Cover(octets, {'length': context.length})


def _make_cover(layer: 'GRE', octets: 'bytes', schema: 'Schema_GRE',  # pylint: disable=unused-argument
                context: 'Context') -> 'Optional[Cover]':  # pylint: disable=unused-argument
    """Give the octets a construction computes the checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the header built.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        :data:`None` with ``C`` clear, which leaves the field out; otherwise the
        header built and its payload.

    """
    if schema.checksum is None:
        return None
    return Cover(octets)


class GRE(Link[Data_GRE, Schema_GRE],
         schema=Schema_GRE, data=Data_GRE):
    """This class implements Generic Routing Encapsulation (GRE).

    The Protocol Type field is dispatched as an EtherType through
    :attr:`Link.__proto__ <pcapkit.protocols.link.link.Link.__proto__>`,
    exactly as :class:`~pcapkit.protocols.link.vlan.protocol.VLAN` resolves its own
    ``type`` field -- so, unlike
    :class:`~pcapkit.protocols.link.frad.protocol.FRAD`, this class declares no
    registry of its own.

    The checksum, present when ``C`` is set, is verified on read under
    :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, and computed by
    :meth:`make` when ``checksum_present`` asks for one without giving it.
    Neither this header nor the Linux cooked-capture header before it states
    a length, so the message runs to the end of its frame. A frame the
    capture cut short, holding fewer octets than its original length, reads
    as :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`,
    as :data:`~pcapkit.utilities.contextvars.frame_length` tells it
    (:issue:`2653`), and so does a header the data ends inside
    (:issue:`2689`). The header records such a cut, so the message rebuilt on
    its own reads as cut too (:issue:`2711`).

    .. versionchanged:: 1.13.0

       Under the DPKT and ``wireshark`` mimics, a Protocol Type of
       ``0x2000`` is read as
       :class:`~pcapkit.protocols.application.cdp.protocol.CDP`, as each engine
       reads it (:ref:`mimic-mode-cdp`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the frame declares where ``C`` is set, over the header and the
    #: payload with no pseudo-header (:rfc:`2784#section-2.5`).
    __checksum__ = Checksum(field='checksum', algorithm=Algorithm(verify=_verify, compute=internet_checksum),
                            read=_read_cover, make=_make_cover)

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Generic Routing Encapsulation"]':
        """Name of current protocol."""
        return 'Generic Routing Encapsulation'

    @property
    def alias(self) -> 'Literal["GRE"]':
        """Acronym of corresponding protocol."""
        return 'GRE'

    @property
    def length(self) -> 'int':
        """Header length of current protocol."""
        return self._info.len

    @property
    def protocol(self) -> 'Enum_EtherType':
        """Name of next layer protocol."""
        return self._info.protocol_type

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["GRE"]]':
        """Index ID of the protocol."""
        return ('GRE',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_GRE':  # pylint: disable=unused-argument
        """Read Generic Routing Encapsulation (GRE) frame.

        Structure of a GRE frame, with every optional field present; see the
        module docstring for the full diagram:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |C| |K|S| Reserved0       | Ver |         Protocol Type         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version Number is not ``0``, or Routing
                Present (bit 1) is set; with
                :data:`~pcapkit.utilities.config.MIMIC` unset, if bit 4 or 5 is
                set (:rfc:`2784#section-2.3`); under an engine, if
                Acknowledgment Present (bit 8) is set where it reads an
                Acknowledgment Number; under ``scapy``, if the Protocol Type is
                ``0x880B`` with ``C`` set or ``K`` clear (:issue:`4394`) -- see
                the module docstring's *Scope* section. On a construction, if
                bits 6 to 12 or Reserved1 hold a bit set
                (:rfc:`2784#section-2.3`, :rfc:`2784#section-2.6`), unless that
                engine accepts it (:ref:`mimic-mode-gre`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, bits 6 to 12 or
                Reserved1 hold a bit set, unless that engine accepts it.

        .. versionchanged:: 1.13.0

           Bit 1 set is refused, as are bits 4 and 5 with
           :envvar:`PCAPKIT_MIMIC` unset and bit 8 where an engine reads an
           Acknowledgment Number, and under ``scapy`` a header at Protocol Type
           ``0x880B`` with ``C`` set or ``K`` clear; bits 6 to 12 and Reserved1
           set are warned of, and refused on a construction (:issue:`4323`,
           :issue:`4394`).

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        flags = schema.flags
        if flags['version']:
            raise ProtocolError(f'{self.alias}: invalid version: {flags["version"]}')
        # Bits 1, 4 and 5 are discarded unset (RFC 2784 s2.3); an engine refuses a
        # header it reads by another layout (#4323, #4394).
        reserved = flags['reserved_1'] << 14 | flags['reserved_2'] << 3
        verdict = engine_verdict(MIMIC_RULES.layout, flags, schema.protocol_type)
        if verdict == 'refuse':
            report(f'{self.alias}: invalid flags: {reserved:#06x} at Protocol Type '
                   f'{int(schema.protocol_type):#06x}, read as another layout', verdict=verdict, structural=True)
        if verdict is None and (flags['reserved_1'] or flags['reserved_2'] >> 7):
            report(f'{self.alias}: invalid flags: {reserved:#06x}, bit 1, 4 or 5 set, which RFC 2784 discards',
                   structural=True)
        verdict = engine_verdict(MIMIC_RULES.checksum_key, flags, schema.protocol_type)
        if verdict == 'refuse':
            found = ' and '.join([*(['C set'] if flags['checksum_present'] else []),
                                  *([] if flags['key_present'] else ['K clear'])])
            report(f'{self.alias}: invalid flags: {found} at Protocol Type {int(schema.protocol_type):#06x}, '
                   'read as another layout', verdict=verdict, structural=True)
        check_rules(schema, alias=self.alias, verdict=engine_verdict(MIMIC_RULES.reserved))

        _hdr_len = 4
        _checksum = None  # type: Optional[int]
        _reserved1 = None  # type: Optional[int]
        if flags['checksum_present']:
            _checksum = schema.checksum
            _reserved1 = schema.reserved1
            _hdr_len += 4

        _key = None  # type: Optional[int]
        if flags['key_present']:
            _key = schema.key
            _hdr_len += 4

        _sequence_number = None  # type: Optional[int]
        if flags['sequence_present']:
            _sequence_number = schema.sequence_number
            _hdr_len += 4

        gre = Data_GRE(
            checksum_present=bool(flags['checksum_present']),
            key_present=bool(flags['key_present']),
            sequence_present=bool(flags['sequence_present']),
            reserved=reserved,
            version=flags['version'],
            protocol_type=schema.protocol_type,
            checksum=_checksum,
            reserved1=_reserved1,
            key=_key,
            sequence_number=_sequence_number,
            len=_hdr_len,
        )
        verify_declared(self, gre, Context(length=length))
        return self._decode_next_layer(gre, schema.protocol_type, length - _hdr_len)

    def make(self, *,
             checksum: 'Optional[int]' = None,
             reserved1: 'Optional[int]' = None,
             checksum_present: 'Optional[bool]' = None,
             key: 'Optional[int]' = None,
             sequence_number: 'Optional[int]' = None,
             reserved: 'int' = 0,
             version: 'Literal[0]' = 0,
             protocol_type: 'Enum_EtherType | int' = Enum_EtherType.Internet_Protocol_version_4,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_GRE':
        """Make (construct) packet data.

        The presence of each optional field is inferred from whether its
        value is given, as :meth:`L2TPv2.make
        <pcapkit.protocols.link.l2tpv2.protocol.L2TPv2.make>` infers ``S`` from
        whether ``ns``/``nr`` are given: passing ``checksum`` sets ``C``,
        ``key`` sets ``K``, and ``sequence_number`` sets ``S``. ``C`` can be
        set without a ``checksum`` too, through ``checksum_present``, as
        L2TPv2's ``length_flag`` sets ``L`` without a length.

        Args:
            checksum: Checksum; setting this also sets ``C``. If :data:`None`
                with ``C`` set, computed over the header and ``payload``
                (:rfc:`2784#section-2.5`) when
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, zero
                when it is off.
            reserved1: Reserved1, which a sender zeroes
                (:rfc:`2784#section-2.6`); only meaningful, and only accepted,
                when ``C`` is set. Defaults to ``0`` when ``C`` is set and this
                is not.
            checksum_present: Whether ``C`` is set, and the Checksum and
                Reserved1 fields present. When :data:`None`, ``C`` is set if
                ``checksum`` is given.
            key: Key, :rfc:`2890`; setting this also sets ``K``.
            sequence_number: Sequence Number, :rfc:`2890`; setting this also
                sets ``S``.
            reserved: Reserved bits of the flags word, in their on-wire
                positions (bit 1 and bits 4-12, i.e. within ``0x4FF8``), which a
                sender zeroes (:rfc:`2784#section-2.3`).
            version: Version Number; :rfc:`2784` fixes this at ``0``.
            protocol_type: Protocol Type: the EtherType of the encapsulated
                payload.
            payload: Payload data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``checksum`` or ``reserved1`` is given with ``C``
                clear; if ``reserved`` sets a bit outside ``0x4FF8``; if the
                header is one :meth:`read` refuses; if ``reserved`` sets another
                bit, or ``reserved1`` is nonzero, unless the engine
                :data:`~pcapkit.utilities.config.MIMIC` names accepts it
                (:ref:`mimic-mode-gre`, :issue:`4323`); if ``version``
                does not fit in 3 bits; if ``protocol_type`` is a name, a
                :obj:`bool`, or a member or code its field cannot carry; or if
                ``checksum``, ``key`` or ``sequence_number`` is given but does
                not fit the width of its field (16 bits for ``checksum``, 32
                bits for ``key`` and ``sequence_number``).

        """
        protocol_type_ = self._make_index(protocol_type, Enum_EtherType, bits=16,
                                          name='protocol type')

        if checksum_present is None:
            checksum_present = checksum is not None
        elif not checksum_present and checksum is not None:
            raise ProtocolError(f'{self.alias}: checksum given with checksum_present=False')
        if reserved1 is not None and not checksum_present:
            raise ProtocolError(f'{self.alias}: reserved1 given without checksum')
        if checksum_present:
            if checksum is not None:
                checksum = self._make_uint(checksum, bits=16, name='checksum')
            if reserved1 is None:
                reserved1 = 0
            else:
                reserved1 = self._make_uint(reserved1, bits=16, name='reserved1')

        key_present = key is not None
        if key_present:
            key = self._make_uint(key, bits=32, name='key')

        sequence_present = sequence_number is not None
        if sequence_present:
            sequence_number = self._make_uint(sequence_number, bits=32, name='sequence_number')

        if reserved & ~0x4FF8:
            raise ProtocolError(f'{self.alias}: reserved bits outside 0x4FF8: {reserved:#06x}')
        self._make_uint(version, bits=3, name='version')

        schema = Schema_GRE(
            flags={
                'checksum_present': checksum_present,
                'reserved_1': (reserved >> 14) & 0b1,
                'key_present': key_present,
                'sequence_present': sequence_present,
                'reserved_2': (reserved >> 3) & 0x1FF,
                'version': version,
            },
            protocol_type=protocol_type_,
            checksum=0 if checksum_present and checksum is None else checksum,
            reserved1=reserved1,
            key=key,
            sequence_number=sequence_number,
            payload=payload,
        )
        compute_declared(self, schema, checksum)
        return schema

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ protocol
            numbers, which
            :attr:`Internet.__proto__ <pcapkit.protocols.internet.internet.Internet.__proto__>`
            is keyed by.
            :attr:`LinuxSLL.__proto__ <pcapkit.protocols.link.linux_sll.protocol.LinuxSLL.__proto__>`
            names its own keys for this class,
            :attr:`~pcapkit.const.linux.arphrd.ARPHRD.IPGRE` and
            :attr:`~pcapkit.const.linux.arphrd.ARPHRD.IP6GRE`
            (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.GRE  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[16]':
        """Return an estimated length for the object.

        The longest form -- every optional field present, 16 octets -- per
        the reason :meth:`L2TPv2.__length_hint__
        <pcapkit.protocols.link.l2tpv2.protocol.L2TPv2.__length_hint__>` gives for a
        variable-length header.

        """
        return 16

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_GRE') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'checksum': data.checksum,
            'reserved1': data.reserved1,
            'key': data.key,
            'sequence_number': data.sequence_number,
            'reserved': data.reserved,
            'version': data.version,
            'protocol_type': data.protocol_type,
            'payload': cls._make_payload(data),
        }

    @beholder  # type: ignore[arg-type]
    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor.

        Arguments:
            proto: next layer protocol index, the Protocol Type field
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack
                <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of next layer, the one :meth:`Link._import_ethertype
            <pcapkit.protocols.link.link.Link._import_ethertype>` imports for
            ``proto`` at GRE's own site.

        Note:
            It imports as :meth:`Link._import_ethertype
            <pcapkit.protocols.link.link.Link._import_ethertype>` does rather than
            calling it, as a header that took a frame more would take one more per
            header a parse nests (:issue:`3081`).

        """
        if TYPE_CHECKING:
            protocol: 'Type[ProtocolBase]'

        file_ = self._get_payload()
        if length is None:
            length = len(file_)

        empty = self._empty_next_layer(file_, length)
        if empty is not None:
            protocol = empty
        elif self._sigterm:
            from pcapkit.protocols.misc.raw.protocol import \
                Raw as protocol  # isort: skip # pylint: disable=import-outside-toplevel
        elif proto in (engine_verdict(MIMIC_UNREGISTERED_ETHERTYPES.gre) or ()):
            protocol = ModuleDescriptor('pcapkit.protocols.application.cdp.protocol', 'CDP').klass
        else:
            protocol = self._lookup_next_layer(self.__proto__, proto)

        return self._parse_next_layer(protocol, file_, length, alias=proto, packet=packet,
                                      layer=self._exlayer, protocol=self._exproto,
                                      context=self._exctx)
