# -*- coding: utf-8 -*-
"""IPv6 - Internet Protocol version 6
========================================

.. module:: pcapkit.protocols.internet.ipv6.protocol

:mod:`pcapkit.protocols.internet.ipv6.protocol` contains
:class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6` only,
which implements the extractor for Internet Protocol
version 6 (IPv6) [*]_, whose structure is described
as below:

======= ========= ===================== =======================================
Octets      Bits        Name                    Description
======= ========= ===================== =======================================
  0           0   ``ipv6.version``            Version (``6``)
  0           4   ``ipv6.class``              Traffic Class
  1          12   ``ipv6.label``              Flow Label
  4          32   ``ipv6.payload``            Payload Length (header excluded)
  6          48   ``ipv6.next``               Next Header
  7          56   ``ipv6.limit``              Hop Limit
  8          64   ``ipv6.src``                Source Address
  24        192   ``ipv6.dst``                Destination Address
======= ========= ===================== =======================================

.. [*] https://en.wikipedia.org/wiki/IPv6_packet

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.internet.ipv6.protocol.IPV6_HEADER_LEN`` and
   ``pcapkit.protocols.internet.ipv6.protocol.IPV6_NEXT_HEADER_OFFSET``, now
   :data:`pcapkit.corekit.const.ip_header.IPV6_HEADER_LEN` and
   :data:`pcapkit.corekit.const.ip_header.IPV6_NEXT_HEADER_OFFSET` (:issue:`2883`).

"""
import contextlib
import ipaddress
import itertools
from typing import TYPE_CHECKING, cast

from pcapkit.const.ipv6.extension_header import ExtensionHeader as Enum_ExtensionHeader
from pcapkit.const.ipv6.option import Option as Enum_Option
from pcapkit.const.ipv6.routing import Routing as Enum_Routing
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.const.ip_header import IP_MAX_LENGTH, IPV6_HEADER_LEN, IPV6_NEXT_HEADER_OFFSET
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.protochain import ProtoChain
from pcapkit.corekit.schema.jumbogram import jumbo_payload_length
from pcapkit.corekit.schema.short_read import carry_framing, cut_on_its_own, framing_length
from pcapkit.protocols.internet.internet import _MIMIC_HOPOPT_PLACEMENT
from pcapkit.protocols.internet.ip.protocol import IP
from pcapkit.protocols.internet.ipv6.data import IPv6 as Data_IPv6
from pcapkit.protocols.internet.ipv6.schema import IPv6 as Schema_IPv6
from pcapkit.protocols.internet.ipv6.schema import jumbogram_errors
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, engine_verdict, nonconforming, report
from pcapkit.utilities.contextvars import constructing, frame_depth, rebuilding
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from ipaddress import IPv6Address
    from typing import IO, Any, ContextManager, Mapping, Optional, Type

    from typing_extensions import Literal

    from pcapkit.protocols.internet.ah.protocol import AH
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['IPv6']

#: What computes the upper layer's pending checksum in :meth:`IPv6.make`, and what
#: verifies it in :meth:`IPv6.__post_init__`, resolved there rather than
#: imported, so their first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_COMPUTE_UPPER: 'ModuleDescriptor[Any]' = \
    ModuleDescriptor('pcapkit.protocols.misc.checksum.ip_pseudo.protocol', 'compute_upper')
_VERIFY_UPPER: 'ModuleDescriptor[Any]' = \
    ModuleDescriptor('pcapkit.protocols.misc.checksum.ip_pseudo.protocol', 'verify_upper')
#: The extension header base whose lengths :meth:`IPv6.make` checks, resolved
#: there for the same reason.
_IPV6_EXT: 'ModuleDescriptor[Any]' = \
    ModuleDescriptor('pcapkit.protocols.internet.ipv6_ext.protocol', 'IPv6_Ext')
#: The Fragment header, whose stop :meth:`IPv6._stops_next_layer` also meets,
#: resolved there for the same reason.
_IPV6_FRAG: 'ModuleDescriptor[Any]' = \
    ModuleDescriptor('pcapkit.protocols.internet.ipv6_frag.protocol', 'IPv6_Frag')


class IPv6(IP[Data_IPv6, Schema_IPv6],
           schema=Schema_IPv6, data=Data_IPv6):
    """This class implements Internet Protocol version 6.

    .. versionchanged:: 1.5.0

       * A Shim6 header, which has no dedicated parser, and an extension
         header other than ESP whose dedicated parser raises are parsed by
         :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`, so the rest
         of the chain is still walked (:issue:`891`).
       * A rebuild from
         :meth:`~pcapkit.protocols.internet.internet.Internet.from_data`
         keeps the Payload Length a truncated capture declares
         (:issue:`1155`), and the octets past it as
         :attr:`~pcapkit.protocols.internet.ipv6.schema.IPv6.trailer`
         (:issue:`1209`).
       * Next Header codes 253 and 254 are parsed and rebuilt once
         (:issue:`1231`), and a cut extension header chain rebuilds byte for
         byte (:issue:`1471`, :issue:`1473`).

    .. versionchanged:: 1.6.0

       * An extension header whose dedicated parser raises is the upper
         layer, parsed once as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, and
         the chain walk stops there, as :rfc:`8200#section-4` has a node
         discard such a packet (:issue:`2477`).
       * ``next`` of :meth:`make` takes a member or an :class:`int` code,
         resolved with the enumeration's ``get``; a name, a :obj:`bool`, or a
         code that does not fit in one octet raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than
         resolving against an enumeration inferred from the caller's frame or
         writing a different value (:issue:`2594`).

    .. versionremoved:: 1.6.0

       * ``__generic_ext_codes__``, the extension headers whose dedicated
         parser raising fell back to
         :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`
         (:issue:`2477`).
       * The ``next_default``, ``next_namespace`` and ``next_reversed``
         arguments of :meth:`make`; resolve a name with
         :meth:`~pcapkit.protocols.protocol.Protocol.resolve_index` first
         (:issue:`2594`).

    .. versionchanged:: 1.8.0

       A ``protocol=`` stop at an extension header the walk parses, by name or
       by class, ends the walk there, and the rest of the packet is the
       :class:`~pcapkit.protocols.misc.raw.protocol.Raw` upper layer, as at a
       stop at this layer (:issue:`3067`).

    .. versionchanged:: 1.10.0

       * A packet making an error :rfc:`2675#section-3` has a receiver detect
         is read on and warned of, once per error, where it was refused, and a
         construction still refuses it; :envvar:`PCAPKIT_MIMIC` follows each
         engine, as :ref:`mimic-mode-ipv6` lists (:issue:`3270`). Beside a
         Jumbo Payload option, a non-zero Payload Length sizes the payload.
       * A rebuild from
         :meth:`~pcapkit.protocols.internet.internet.Internet.from_data` warns
         of its extension headers once per offending field, as its parse does,
         where it warned twice (:issue:`3401`).
       * Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, a Payload Length or
         Jumbo Payload Length longer than the octets on the wire past the
         header warns on a parse and a rebuild, and a construction refuses it,
         where both were silent (:issue:`3531`); inside another IP layer, those
         octets are no more than that layer had (:issue:`3537`). A zero Payload
         Length beside neither a Hop-by-Hop Options header nor No Next Header
         warns on a parse, a rebuild and a construction, and is built
         (:issue:`3536`).

    """

    #: The ``Raw`` a header-walk stopped on, returned unparsed as the upper layer.
    _walk_upper = None  # type: Optional[ProtocolBase]

    #: Keys a parse adds beyond those of
    #: :attr:`ProtocolBase.__parse_keys__ <pcapkit.protocols.protocol.ProtocolBase.__parse_keys__>`,
    #: as the extension headers it holds by name (:issue:`4079`).
    #:
    #: .. versionadded:: 1.13.0
    __parse_keys__ = ('hopopt', 'opts', 'route', 'frag', 'mh', 'hipv1', 'hipv2')

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Internet Protocol version 6"]':
        """Name of corresponding protocol."""
        return 'Internet Protocol version 6'

    @property
    def length(self) -> 'Literal[40]':
        """Header length of corresponding protocol."""
        return IPV6_HEADER_LEN  # type: ignore[return-value]

    @property
    def protocol(self) -> 'Enum_TransType':
        """Name of next layer protocol."""
        return self._info.protocol

    # source IP address
    @property
    def src(self) -> 'IPv6Address':
        """Source IP address."""
        return self._info.src

    # destination IP address
    @property
    def dst(self) -> 'IPv6Address':
        """Destination IP address."""
        return self._info.dst

    @property
    def extension_headers(self) -> 'OrderedMultiDict[Enum_ExtensionHeader, ProtocolBase]':
        """IPv6 extension header records."""
        return self._exthdr

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, *,
             __packet__: 'Optional[dict[str, Any]]' = None, **kwargs: 'Any') -> 'Data_IPv6':  # pylint: disable=unused-argument
        """Read Internet Protocol version 6 (IPv6).

        Structure of IPv6 header [:rfc:`8200`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |Version| Traffic Class |           Flow Label                  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |         Payload Length        |  Next Header  |   Hop Limit   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                         Source Address                        +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                      Destination Address                      +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            __packet__: Optional packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the version is not 6; or, on a construction, if
                the packet makes one of the errors :rfc:`2675#section-3` has a
                receiver detect (see
                :func:`~pcapkit.protocols.internet.ipv6.schema.jumbogram_errors`),
                unless :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or
                ``'scapy'``; or, on a construction under ``'wireshark'``, if
                its Payload Length, or a jumbogram's Jumbo Payload Length, is
                longer than the octets past its header. Parsed on its own, a
                version, Payload Length or Next Header the cut left as zero is
                the short read's (:issue:`2880`). Or, on a construction, if a
                Hop-by-Hop Options header follows another extension header,
                which :rfc:`8200#section-4.1` forbids, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or
                ``'scapy'`` (:issue:`3975`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the packet makes such
                an error, once per error, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or
                ``'scapy'``; or if, under ``'wireshark'``, that length is longer
                than the octets on the wire past the header, those a capture
                cut off the frame counted, as its lengths give them or a
                rebuild's parse counted them (:issue:`4124`), or those
                an enclosing IP layer declares, no more than it had on the wire
                (:issue:`3531`, :issue:`3537`). A packet parsed on its own is
                not checked, its data's end being a cut, nor its rebuild, but
                one parsed first in its frame is, as its parse was
                (:issue:`4133`). Under ``'wireshark'``
                too, if its Payload Length is 0 beside neither a Hop-by-Hop
                Options header nor No Next Header, on a construction as well
                (:issue:`3536`). Or if, on a parse or a rebuild, a Hop-by-Hop
                Options header follows another extension header, read on,
                unless ``'dpkt'`` or ``'scapy'`` (:issue:`3975`).

        .. versionchanged:: 1.12.1

           Parsed on its own, a packet whose data ends inside its Hop-by-Hop
           Options header is not taken to lack the Jumbo Payload option the
           cut may hide, but under :data:`~pcapkit.utilities.config.MIMIC`
           ``'wireshark'``, as tshark flags such a cut (:issue:`3870`).

        .. versionchanged:: 1.13.0

           A Hop-by-Hop Options header behind another extension header warns,
           and is refused on construction (:issue:`3975`).

           Rebuilt from a frame the capture cut short, it counts the octets cut
           off on the wire as its parse did, so it warns of no Payload Length
           its parse read within them (:issue:`4124`). Parsed first in its
           frame, it is rebuilt on its own warning of a Payload Length past the
           wire as its parse did (:issue:`4133`).

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        # NOTE: This class reads IPv6 only, as ``IPv4.read`` reads IPv4 only; telling the two
        # apart by the Version is left to the dispatchers (#1680).
        if schema.hextet['version'] != 6 and not cut_on_its_own(schema, 'hextet', 1):
            raise ProtocolError(f"[IPv6] invalid version: {schema.hextet['version']}")

        rest = schema.get_payload() + schema.trailer
        ipv6 = Data_IPv6.from_dict({
            'version': schema.hextet['version'],
            'class': schema.hextet['class'],
            'label': schema.hextet['label'],
            'payload': schema.length,
            'next': schema.next,
            'limit': schema.limit,
            'src': schema.src,
            'dst': schema.dst,
        })  # type: Data_IPv6

        # NOTE: Octets captured past the Payload Length are kept as captured,
        # see :meth:`IPv4.read <pcapkit.protocols.internet.ipv4.protocol.IPv4.read>` (#1209).
        if schema.trailer:
            ipv6.__update__({
                'trailer': schema.trailer,
            })

        # NOTE: A jumbogram's extent is its Jumbo Payload Length, not the zero Payload Length, see
        # ``Schema_IPv6.post_process`` (#1434); a non-zero one wins over the option, as there.
        jumbo = jumbo_payload_length(schema.next, rest)
        extent = jumbo if jumbo is not None and not schema.length else schema.length
        sized = not schema.length and jumbo is not None and jumbo > IP_MAX_LENGTH

        # NOTE: Wireshark flags a length past the octets on the wire, a capture cut counted as the frame's or the outer
        # layer's lengths give it (#3531); a parse on its own ends at a cut (#2880), a construction at the packet's end.
        framing = framing_length(self, len(rest), length) if config.MIMIC == 'wireshark' else None
        if framing is not None:
            name, declared = (('Jumbo Payload Length', cast('int', jumbo)) if sized
                              else ('Payload Length', schema.length))
            if declared > framing:
                nonconforming(f'{self.alias}: {name} {declared} exceeds the framing length of {framing} octets')

        # NOTE: By RFC 8200 s3 a zero Payload Length leaves no payload; RFC 2675 s3 refuses it only as a jumbogram's
        # missing its option. Wireshark flags one beside a Next Header but 0, as a cut one reads, or 59 (#3536).
        if (config.MIMIC == 'wireshark' and not schema.length
                and schema.next not in (Enum_TransType.HOPOPT, Enum_TransType.IPv6_NoNxt)):
            anomalous(f'{self.alias}: Payload Length 0 leaves no payload for Next Header {int(schema.next)}')

        # update packet info
        if __packet__ is None:
            __packet__ = {}
        __packet__.update({
            'src': ipv6.src,
            'dst': ipv6.dst,
        })

        # NOTE: The octets on the wire past this layer's data bound those of an IP layer inside it (#3537).
        with carry_framing(framing, len(rest)):
            ipv6 = self._decode_next_layer(ipv6, schema.next, extent, packet=__packet__)  # pylint: disable=no-member

        def fragment() -> 'bool':
            """Whether the walk above met a Fragment header."""
            return Enum_ExtensionHeader.IPv6_Frag in self._exthdr

        # NOTE: Each error RFC 2675 s3 has a receiver detect (#1687) is read on (#3270); Wireshark's
        # ``dissect_fraghdr`` flags a Fragment header beside a jumbogram it sizes alone.
        if not cut_on_its_own(schema, 'next'):
            # NOTE: On its own, the data's end is a cut that may hide the option (#3870); tshark 5.0.1 flags a
            # capture cut inside it as lacking one.
            cut = not (frame_depth.get() or constructing.get() == 'fields' or config.MIMIC == 'wireshark')
            for error in jumbogram_errors(schema.length, schema.next, rest,
                                          None if config.MIMIC == 'wireshark' and not sized else fragment, cut=cut):
                nonconforming(f'{self.alias}: {error}', mimic=self._mimic())
        return ipv6

    def make(self, *,
             traffic_class: 'int' = 0,
             flow_label: 'int' = 0,
             next: 'Enum_TransType | int' = Enum_TransType.UDP,
             hop_limit: 'int' = 64,  # reasonable default
             src: 'IPv6Address | str | bytes | int' = '::1',
             dst: 'IPv6Address | str | bytes | int' = '::',
             payload_length: 'Optional[int]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_IPv6':
        """Make (construct) packet data.

        An upper layer whose ``make()`` left its checksum pending, as the
        payload or past the extension headers it is constructed with, gets it
        computed under :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`, see
        :func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.compute_upper`.

        An extension header ``payload`` chains as a layer, as far as a
        receiver's walk reaches, must be a multiple of 8 octets long
        (:rfc:`8200#section-4`), unless its class clears
        :attr:`IPv6_Ext._ipv6_aligned
        <pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext._ipv6_aligned>`.
        A chain given as octets is written as is, as :meth:`_make_data`
        rebuilds a captured one.

        Args:
            traffic_class: Traffic class.
            flow_label: Flow label.
            next: Next header.
            hop_limit: Hop limit.
            src: Source IP address.
            dst: Destination IP address.
            payload_length: Length of the payload, extension headers included
                (:rfc:`8200#section-3`); computed from the payload when
                omitted, and zero (a jumbogram) if that exceeds 65,535 octets
                or the payload starts with a Hop-by-Hop Options header carrying
                a Jumbo Payload option, whose Jumbo Payload Length then counts
                the payload, that header included (:rfc:`2675#section-2`).
            payload: Payload data. A parsed layer counts as all of its octets,
                its own trailer included, so an IPv6 packet carried in IPv6
                whose upper layer leaves octets past its Payload Length needs
                them counted in this ``payload_length`` too.
            trailer: Octets after the packet, outside the Payload Length or a
                jumbogram's Jumbo Payload Length, such as link-layer padding,
                and so any past either; written as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``next`` is a name, a :obj:`bool`, or a member
                or code that does not fit in one octet, or an extension header
                chained as a layer is not a multiple of 8 octets long; or if,
                on a construction, ``payload_length`` is shorter than
                ``payload``, unless it is a zero beside a Hop-by-Hop Options
                header, which :meth:`read` checks as :rfc:`2675#section-3`
                has it; or if that zero's Jumbo Payload Length is above 65,535
                but shorter than ``payload``, one not above it being such an
                error too; or if, under :data:`~pcapkit.utilities.config.MIMIC`
                ``'wireshark'``, either is longer than ``payload`` and
                ``trailer`` together, which :meth:`read` checks. A rebuild
                from :meth:`~pcapkit.protocols.internet.internet.Internet.from_data`
                passes, as its parse kept the octets past either as
                ``trailer``.

        .. versionchanged:: 1.5.0

           Takes ``payload_length`` ahead of ``payload`` (:issue:`1155`), which
           shifts a positional ``payload``.

        .. versionchanged:: 1.7.0

           * Computes the pending checksum of an upper layer past extension
             headers too (:issue:`2824`).
           * Refuses an extension header that is not a multiple of 8 octets
             long (:issue:`2886`).

        .. versionchanged:: 1.10.0

           * A construction refuses a ``payload_length`` (:issue:`3525`), or a
             jumbogram's Jumbo Payload Length (:issue:`3530`), shorter than
             ``payload`` under every :envvar:`PCAPKIT_MIMIC` value, where it
             was built silently; the octets past it go in ``trailer``.
           * Under ``wireshark`` it refuses either longer than ``payload`` and
             ``trailer`` too (:issue:`3531`).

        """
        next_val = self._make_index(next, Enum_TransType, bits=8, name='next header')

        # NOTE: RFC 8200 s4 makes each extension header a multiple of 8 octets; the walk is
        # the receiver's, over the layers given, as in compute_upper (#2886).
        layer, code, ext = payload, next_val, _IPV6_EXT.klass  # type: Any, Any, Any
        while isinstance(layer, ext) and layer._ipv6_aligned:  # pylint: disable=protected-access
            try:
                Enum_ExtensionHeader(code)
            except ValueError:
                break
            if layer.length % 8:
                raise ProtocolError(f'{self.alias}: invalid {layer.alias} header length: '
                                    f'must be a multiple of 8 octets, not {layer.length}')
            code, layer = getattr(layer.info, 'next', None), getattr(layer.__header__, 'payload', None)

        # NOTE: RFC 8200 s3's Payload Length counts the payload, extension headers included, so octets past it
        # are the trailer (#3525); a zero one beside a Hop-by-Hop Options header is RFC 2675's, which ``read`` checks.
        if (payload_length is not None and payload_length < len(payload) and constructing.get() == 'fields'
                and (payload_length or next_val != Enum_TransType.HOPOPT)):
            raise ProtocolError(f'{self.alias}: Payload Length {payload_length} is shorter than the '
                                f'{len(payload)}-octet payload; pass the octets past it as trailer')

        # NOTE: Written as given, so a truncated capture keeps its declared length (#1155);
        # otherwise computed, or zero for an oversize payload or a jumbogram (#1687).
        if payload_length is None:
            payload_length = len(payload)
            if payload_length > IP_MAX_LENGTH or jumbo_payload_length(next_val, bytes(payload)) is not None:
                payload_length = 0

        # NOTE: RFC 2675 s2's Jumbo Payload Length counts the same payload, its Hop-by-Hop Options header
        # included (#3530); one not above 65,535 is an error of its s3, left to ``read`` as above (#3270).
        jumbo = None if payload_length else jumbo_payload_length(next_val, bytes(payload))
        if jumbo is not None and IP_MAX_LENGTH < jumbo < len(payload) and constructing.get() == 'fields':
            raise ProtocolError(f'{self.alias}: Jumbo Payload Length {jumbo} is shorter than the '
                                f'{len(payload)}-octet payload; pass the octets past it as trailer')

        schema = Schema_IPv6(
            hextet={
                'version': 6,
                'class': traffic_class,
                'label': flow_label,
            },
            length=payload_length,
            next=next_val,
            limit=hop_limit,
            src=src,
            dst=dst,
            payload=payload,
            trailer=trailer,
        )

        # NOTE: An upper layer that left its checksum out, here or past extension headers,
        # gets it over this header's pseudo-header (#2471, #2824).
        if config.CHECKSUM_COMPUTE:
            computed = _COMPUTE_UPPER.klass(schema)
            if computed is not None:
                schema.payload = computed
        return schema

    def unpack(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_IPv6':
        """Unpack (parse) packet data.

        The Version field is checked before the header schema is parsed, so
        octets of another version are refused as such, rather than by whichever
        field of this header they break first (:issue:`2574`).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version field is not ``6``.

        """
        if cast('Optional[Schema_IPv6]', self.__header__) is None and self._data:
            version = self._data[0] >> 4
            if version != 6:
                raise ProtocolError(f'[IPv6] invalid version: {version}')
        return super().unpack(length, **kwargs)

    @classmethod
    def id(cls) -> 'tuple[Literal["IPv6"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('IPv6',)

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.IPv6  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[40]':
        """Return an estimated length for the object."""
        return IPV6_HEADER_LEN  # type: ignore[return-value]

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None,
                      length: 'Optional[int]' = None, **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Once parsed, the checksum of the upper layer is verified over this
        layer's pseudo-header if :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`
        is on, see :func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.verify_upper`,
        the ICV of each Authentication Header it carries over this layer,
        see :meth:`_ah_input`, and the HMAC TLVs of each Segment Routing Header
        it carries, see :meth:`IPv6_Route._verify_hmac
        <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._verify_hmac>`.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            For construction arguments, please refer to :meth:`make`.

        .. versionchanged:: 1.11.0

           Verifies the ICV of each Authentication Header it carries (:issue:`2965`).

        .. versionchanged:: 1.13.0

           Verifies the HMAC TLVs of each Segment Routing Header it carries (:issue:`3748`).

        """
        super().__post_init__(file, length, **kwargs)
        if config.CHECKSUM_VERIFY:
            _VERIFY_UPPER.klass(self)
        # NOTE: The ICV covers this header as the receiver sees it, so it is verified here (#2965).
        for header in self._exthdr.getlist(Enum_ExtensionHeader.AH):  # type: ignore[arg-type]
            cast('AH', header)._verify_icv(self)  # pylint: disable=protected-access
        # NOTE: So is an SRH's HMAC, over this header's Source Address and against its Destination (#3748).
        for header in self._exthdr.getlist(Enum_ExtensionHeader.IPv6_Route):  # type: ignore[arg-type]
            cast('IPv6_Route', header)._verify_hmac(self)  # pylint: disable=protected-access

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_IPv6') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        # NOTE: Rebuilt from ``__exthdr__`` alone, never guessed from the keys of ``data``,
        # whose order an ``Info`` does not promise and which differs on PyPy (#2003).
        exthdr = data.get('__exthdr__')  # type: Optional[tuple[tuple[Type[ProtocolBase], Any], ...]] # pylint: disable=line-too-long
        chain = tuple(exthdr) if isinstance(exthdr, (tuple, list)) else ()
        upper = cls._make_payload(data)
        payload = upper  # type: bytes | ProtocolBase

        # NOTE: Rebuilt in wire order ahead of the upper layer, and quietly, as a payload is: this
        # header's parse walks the same octets and reports what they carry, once (#2711, #3401).
        if chain:
            token = rebuilding.set(True)
            try:
                headers = b''.join(proto.from_data(info).data for proto, info in chain)
            finally:
                rebuilding.reset(token)
            payload = headers + upper.data

        return {
            'traffic_class': data['class'],
            'flow_label': data.label,
            'next': data.next,
            'hop_limit': data.limit,
            'src': data.src,
            'dst': data.dst,
            # NOTE: The parsed payload length, passed through rather than recomputed by ``make``,
            # so a truncated capture rebuilds with the length that was on the wire (#1155).
            'payload_length': data.payload,
            'payload': payload,
            # NOTE: And the octets captured past the Payload Length (#1209).
            'trailer': data.get('trailer', b''),
        }

    def _decode_next_layer(self, ipv6: 'Data_IPv6', proto: 'Optional[int]' = None,  # type: ignore[override] # pylint: disable=arguments-differ,arguments-renamed
                           length: 'Optional[int]' = None, *, packet: 'Optional[dict[str, Any]]' = None) -> 'Data_IPv6':  # pylint: disable=arguments-differ
        """Decode next layer extractor.

        Arguments:
            ipv6: info buffer
            proto: next layer protocol index
            length: valid (*not padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Current protocol with next layer extracted.

        """
        #: Extension headers.
        self._exthdr = OrderedMultiDict()  # type: OrderedMultiDict[Enum_ExtensionHeader, ProtocolBase] # pylint: disable=attribute-defined-outside-init

        hdr_len = self.length       # header length
        raw_len = ipv6.payload if length is None else length  # payload length
        _protos = []                # type: list[ProtocolBase] # ProtoChain buffer
        _exthdr = []                # type: list[tuple[Type[ProtocolBase], Any]] # (parser class, info) per extension header
        split = None                # type: Optional[tuple[int, int]] # at first Fragment header
        opaque = False              # walk ended at a non-zero Fragment Offset
        depth = frame_depth.get()   # layers of the frame up to this one

        # traverse if next header is an extension header
        payload = self.__header__.get_payload()
        while True:
            try:
                ex_proto = Enum_ExtensionHeader(proto)
            except ValueError:
                break

            # NOTE: Past ``EXTENSION_HEADER_LIMIT`` headers, the rest is the upper layer, which
            # ``_import_next_layer`` keeps raw with one warning (#1604).
            if config.EXTENSION_HEADER_LIMIT != -1 and len(_protos) >= config.EXTENSION_HEADER_LIMIT:
                break

            # NOTE: Likewise past ``config.FRAME_LAYER_LIMIT`` layers of the frame (#1610), since
            # each header walked is one of them.
            if config.FRAME_LAYER_LIMIT != -1 and depth + len(_protos) >= config.FRAME_LAYER_LIMIT:
                break

            # # directly break when No Next Header occurs
            # if proto.name == 'IPv6-NoNxt':
            #     proto = None
            #     break

            # NOTE: RFC 8200 s4.1 allows a Hop-by-Hop Options header only immediately after the IPv6
            # header, as tshark's ``ei_ipv6_hopopts_not_first`` flags; it is read on (#3975).
            if ex_proto == Enum_ExtensionHeader.HOPOPT and _protos:
                report(f'{self.alias}: Hop-by-Hop Options header follows {_protos[-1].alias}, where RFC 8200 '
                       'allows one only immediately after the IPv6 header',
                       verdict=engine_verdict(_MIMIC_HOPOPT_PLACEMENT, 'extension'))

            # NOTE: The Payload Length left bounds this header, so with all of it present a longer
            # header is malformed, not capture-cut, which its option area is told (#2694).
            context = dict(packet or {}, __capture_cut__=len(payload) < raw_len)

            # make protocol name
            # NOTE: Counted after every header walked, as if each were dissected by the one before;
            # ESP dissects its decrypted payload even when walked, and those layers count on.
            token = frame_depth.set(depth + len(_protos))
            try:
                next_ = self._import_next_layer(proto, packet=context, version=6, extension=True,
                                                payload=payload)  # type: ignore[misc,call-arg]
            finally:
                frame_depth.reset(token)
            info = next_.info

            # A layer with no ``next`` field ends the walk, as RFC 8200 section 4
            # has a node discard the packet on a malformed header (#2477).
            # It is not recorded as an extension header.
            # A Raw is reused as the upper layer, so the header is not parsed again.
            if not hasattr(info, 'next'):
                from pcapkit.protocols.misc.raw.protocol import Raw  # isort: skip # pylint: disable=import-outside-toplevel
                # Exact type on purpose: Raw subclasses exist, so isinstance would over-match.
                if type(next_) is Raw:  # pylint: disable=unidiomatic-typecheck
                    self._walk_upper = next_
                break

            # NOTE: Added through a ``MultiDict``, so a repeated header keeps its predecessor's
            # info rather than overwriting it, and ``Info.to_dict`` writes every one (#1453).
            name = self._exthdr_key(next_.alias)
            ipv6.__update__(OrderedMultiDict([(name, info)]))

            # record protocol name
            # self._protos = ProtoChain(name, chain, alias)
            _protos.append(next_)
            _exthdr.append((type(next_), info))

            # update header & payload length
            hdr_len += next_.length  # type: ignore[assignment]
            raw_len -= next_.length

            # keep record of extension headers
            self._exthdr.add(ex_proto, next_)

            # update payload for the next header -- either the next extension
            # header, or the upper layer protocol should this be the last one;
            # this must happen before any exit from the loop, since the payload
            # is what gets handed to ``super()._decode_next_layer`` below
            payload = payload[next_.length:]

            proto = info.next

            # keep original data after fragment header
            if ex_proto == Enum_ExtensionHeader.IPv6_Frag:
                # NOTE: The first Fragment header splits the packet for reassembly, so
                # ``fragment``, ``hdr_len`` and ``raw_len`` keep that split as the walk goes on.
                if split is None:
                    split = (hdr_len, raw_len)
                    ipv6.__update__({
                        'fragment': self._read_packet(header=hdr_len, payload=raw_len),
                    })

                # NOTE: Only the first fragment goes on, as it carries every header through the
                # upper layer (RFC 8200 Section 4.5) and is walked as if unfragmented (#1539).
                if not self._is_first_fragment(info):
                    opaque = True
                    break

            # NOTE: A stop met at this header keeps the rest as the raw upper layer, as one met at
            # this layer does, so the frame ends where ``analyze`` does (#3067).
            if next_._sigterm:  # pylint: disable=protected-access
                self._sigterm = True
                break

        # record real header & payload length (headers exclude)
        ipv6.__update__({
            'hdr_len': hdr_len if split is None else split[0],
            'raw_len': raw_len if split is None else split[1],

            # update next header
            'protocol': proto,

            # extension header chain in wire order, with the parser of each,
            # for ``from_data`` (#1473)
            '__exthdr__': tuple(_exthdr),
        })

        # NOTE: A later fragment's slice is left ``Raw`` though ``protocol`` names the upper
        # layer, so ``'UDP' in frame`` does not hold of it; reassembly uses ``fragment`` (#1545).
        self._exthdr_depth = len(_protos)  # the headers the upper layer follows
        scope = contextlib.nullcontext()  # type: ContextManager[None]
        if config.CHECKSUM_VERIFY:
            # NOTE: As in IPv4.read; an atomic fragment, offset zero and no more
            # to come, is a whole packet (#2470).
            from pcapkit.corekit.checksum.internet import fragment_payload  # isort: skip # pylint: disable=import-outside-toplevel
            frags = self._exthdr.getlist(Enum_ExtensionHeader.IPv6_Frag)  # type: ignore[arg-type]
            scope = fragment_payload(any(frag.info.get('offset') or frag.info.get('mf') for frag in frags))
        token = frame_depth.set(depth + len(_protos))
        try:
            with scope:
                return super()._decode_next_layer(ipv6, None if opaque else proto, raw_len, packet=packet,
                                                  ipv6_exthdr=ProtoChain.from_list(_protos),  # type: ignore[arg-type]
                                                  payload=payload)
        finally:
            frame_depth.reset(token)

    @staticmethod
    def _mimic() -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a jumbogram error.

        Returns:
            ``'accept'`` under ``'dpkt'`` and ``'scapy'``, as ``IP6.unpack`` in
            :file:`dpkt/ip6.py` and ``IPv6.extract_padding`` in
            :file:`scapy/layers/inet6.py` check none of the errors;
            :obj:`None` otherwise, as Wireshark's ``dissect_ipv6``,
            ``dissect_opt_jumbo`` and ``dissect_fraghdr`` in
            :file:`epan/dissectors/packet-ipv6.c` flag them with expert info.

        """
        return 'accept' if config.MIMIC in ('dpkt', 'scapy') else None

    @staticmethod
    def _exthdr_key(alias: 'str') -> 'str':
        """Key an extension header's info is written under in :class:`Data_IPv6`.

        Args:
            alias: :attr:`~pcapkit.protocols.protocol.Protocol.alias` of
                the extension header's parser.

        Returns:
            The key; :meth:`str.lstrip` strips a character *set*, which every
            parser's alias is chosen to suit.

        """
        return alias.lstrip('IPv6-').lower()

    @staticmethod
    def _is_first_fragment(info: 'Mapping[str, Any]') -> 'bool':
        """Whether a Fragment header's info is that of a first fragment.

        Args:
            info: info of a Fragment header, as parsed or from :meth:`Info.to_dict
                <pcapkit.corekit.infoclass.Info.to_dict>`

        Returns:
            :data:`True` at a Fragment Offset of zero.

        """
        return info.get('offset') == 0

    def _read_ip_hextet(self) -> 'tuple[int, int, int]':
        """Read the first four octets of IPv6.

        Returns:
            Parsed data of those four octets: version number, traffic class
            and flow label.

        """
        _htet = self._read_fileng(4).hex()
        _vers = int(_htet[0], base=16)      # version number (6)
        _tcls = int(_htet[1:3], base=16)    # traffic class
        _flow = int(_htet[3:], base=16)     # flow label

        return (_vers, _tcls, _flow)

    def _read_ip_addr(self) -> 'IPv6Address':
        """Read IP address.

        Returns:
            Parsed IP address.

        """
        return ipaddress.ip_address(self._read_fileng(16))  # type: ignore[return-value]

    @beholder  # type: ignore[arg-type]
    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # pylint: disable=arguments-differ
                           packet: 'Optional[dict[str, Any]]' = None, version: 'Literal[4, 6]' = 4,
                           extension: 'bool' = False, payload: 'Optional[bytes]' = None) -> 'ProtocolBase':
        """Import next layer extractor.

        Arguments:
            proto: next layer protocol index
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)
            version: IP protocol version
            extension: if is extension header
            payload: payload from packet. If not provided, will extract from
                :meth:`self.__header__.get_payload <pcapkit.protocols.schema.Schema.get_payload>`

        Returns:
            Instance of next layer.

        Notes:
            A header whose dedicated parser raises reaches the
            :func:`~pcapkit.corekit.decorators.beholder` decorating this
            method, which substitutes plain
            :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. That carries no ``next``,
            so :meth:`_decode_next_layer`'s walk stops there, as
            :rfc:`8200#section-4` has a node discard such a packet
            (:issue:`2477`). ``253`` and ``254`` have no dedicated parser and
            reach plain :class:`~pcapkit.protocols.misc.raw.protocol.Raw` with no
            exception involved, which stops the walk the same way. A ``Raw`` the
            walk stopped on is then returned as the upper layer, not parsed
            again.
            :class:`~pcapkit.protocols.internet.esp.protocol.ESP`'s info always carries
            a ``next``, :data:`None` unless its payload was decrypted, since
            :rfc:`4303` encrypts the real value, so the walk ends after it.

            The upper layer past a walk cut at :data:`EXTENSION_HEADER_LIMIT
            <pcapkit.utilities.config.EXTENSION_HEADER_LIMIT>` is the
            next extension header, and is kept raw with one
            :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, as in
            :meth:`Internet._import_next_layer
            <pcapkit.protocols.internet.internet.Internet._import_next_layer>`
            (:issue:`1604`).

        """
        upper, self._walk_upper = self._walk_upper, None
        if upper is not None:
            return upper

        if payload is None:
            file_ = self.__header__.get_payload()
        else:
            file_ = payload
        if length is None:
            length = len(file_)

        protocol, extra = self._next_layer_class(proto, file_, length, extension)
        return self._parse_next_layer(protocol, file_, length, version=version, extension=extension,
                                      alias=proto, packet=packet, layer=self._exlayer,
                                      protocol=self._exproto, context=self._exctx, **extra)

    @classmethod
    def _stops_next_layer(cls, kwargs: 'dict[str, Any]') -> 'bool':
        """Whether :meth:`analyze` keeps a payload given ``kwargs`` raw.

        Arguments:
            kwargs: keyword arguments of the parse, as for
                :meth:`Protocol._stops_next_layer
                <pcapkit.protocols.protocol.Protocol._stops_next_layer>`

        Returns:
            Whether the parse stops at this class or at
            :class:`~pcapkit.protocols.internet.ipv6_frag.protocol.IPv6_Frag`: a
            reassembled payload, which :meth:`analyze` parses, is the next layer
            of its Fragment header (:issue:`2945`).

        """
        # pylint: disable-next=protected-access
        return super()._stops_next_layer(kwargs) or _IPV6_FRAG.klass._stops_next_layer(kwargs)

    def _ah_input(self, ah: 'AH') -> 'tuple[bytes, Optional[bytes], IPv6Address]':
        """Give what the ICV of an Authentication Header this layer carries covers of it.

        That is this header and the extension headers ahead of ``ah`` as
        :rfc:`4302#section-3.3.3.1.2` and Appendix A2 have the receiver see
        them. Traffic Class, Flow Label and Hop Limit are zeroed. Each option
        of a Hop-by-Hop or Destination Options header keeps its type and
        length, but its data is zeroed if its type says it may change en route
        (:rfc:`8200#section-4.2`), and a Home Address option and the source
        swap addresses (:rfc:`6275#section-9.3.1`). A Routing header of Type 0
        or 2 reads as it will once Segments Left is zero, the destination its
        last address (:rfc:`6275#section-11.3.2`), and a Fragment header with
        no fragment offset or more fragments is removed. See
        :meth:`AH._verify_icv <pcapkit.protocols.internet.ah.protocol.AH._verify_icv>`.

        With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, it is
        what ``zero_mutable_fields`` in Scapy's :file:`scapy/layers/ipsec.py`
        gives on receipt (:ref:`mimic-mode-ah`): the option data is zeroed as
        above but for an RPL Option's of type 0x63, and the headers are
        otherwise as captured, with no Home Address swapped back and the
        destination that of this header. Only a Hop-by-Hop or Destination
        Options header is read, so a Routing header of any type or a Fragment
        header leaves every header after it as captured too, and neither is
        refused. The octets after the packet are covered as well.

        Args:
            ah: An Authentication Header among this layer's extension headers.

        Returns:
            The headers ahead of ``ah`` as the receiver sees them; the octets
            from ``ah`` to the end of the packet, or :data:`None` where fewer
            were captured; and the final destination.

        Raises:
            ProtocolError: Quietly, if a header ahead of ``ah`` is a fragment's
                (:rfc:`4302#section-3.4.1`), is another Authentication Header,
                is one whose mutable fields Appendix A2 does not define, such as
                a Routing header of another type, or is malformed, or the payload
                ends inside ``ah``. With :data:`~pcapkit.utilities.config.MIMIC`
                at ``'scapy'``, only if one ahead is another Authentication
                Header or Scapy dissects none after it, or the payload ends
                inside ``ah``.

        .. versionadded:: 1.11.0

        """
        data, info = self._data, self._info
        view = bytearray(data[:IPV6_HEADER_LEN])
        view[0] &= 0xF0
        view[1:4] = bytes(3)
        view[7] = 0
        src, dst = info.src.packed, info.dst.packed

        extent = info.payload or jumbo_payload_length(info.next, data[IPV6_HEADER_LEN:]) or 0

        # NOTE: ``link`` is where the Next Header naming the header at ``offset`` sits in ``view``.
        offset, link, removed, routed = IPV6_HEADER_LEN, IPV6_NEXT_HEADER_OFFSET, 0, False
        # NOTE: Scapy reads Hop-by-Hop and Destination Options headers alone, up to the first other
        # header, and leaves each of them as captured but for option data.
        scapy, walk = config.MIMIC == 'scapy', True
        ahead = itertools.takewhile(lambda item: item[1] is not ah, self._exthdr.items(multi=True))
        for code, header in ahead:
            octets = bytearray(data[offset:offset + header.length])
            if code in (Enum_ExtensionHeader.HOPOPT, Enum_ExtensionHeader.IPv6_Opts):
                home = self._ah_options(octets) if walk else None
                if home is not None and code == Enum_ExtensionHeader.IPv6_Opts and not scapy:
                    src, octets[home:home + 16] = bytes(octets[home:home + 16]), src
            elif code in (Enum_ExtensionHeader.IPv6_Route, Enum_ExtensionHeader.IPv6_Frag) and scapy:
                walk = False
            elif code == Enum_ExtensionHeader.IPv6_Route:
                if routed and octets[3:4] != b'\x00':
                    raise ProtocolError(f'{self.alias}: Routing headers with segments left', quiet=True)
                routed = routed or octets[3:4] != b'\x00'
                dst = self._ah_route(octets, dst)
            elif code == Enum_ExtensionHeader.IPv6_Frag:
                # NOTE: Offset and M flag; a whole packet's header is removed, its Next
                # Header taking its place (RFC 4302 Appendix A2).
                if int.from_bytes(octets[2:4], 'big') & 0xFFF9:
                    raise ProtocolError(f'{self.alias}: fragment; the ICV covers the reassembled '
                                        f'packet (RFC 4302 s3.4.1)', quiet=True)
                view[link] = octets[0]
                offset, removed = offset + header.length, removed + header.length
                continue
            elif code == Enum_ExtensionHeader.AH:
                # NOTE: The sender inserts the outer one last, so the inner ICV is computed without it.
                raise ProtocolError(f'{self.alias}: another Authentication Header ahead of this one, '
                                    f'which its ICV was computed without', quiet=True)
            else:
                raise ProtocolError(f'{self.alias}: {code.name} ahead of the Authentication Header has '
                                    f'mutable fields RFC 4302 Appendix A2 does not define', quiet=True)
            link = len(view)
            view += octets
            offset += header.length

        end = IPV6_HEADER_LEN + extent
        if end < offset + ah.length:
            raise ProtocolError(f'{self.alias}: Payload Length {extent} ends inside the '
                                f'Authentication Header', quiet=True)
        if removed and info.payload:
            view[4:IPV6_NEXT_HEADER_OFFSET] = (info.payload - removed).to_bytes(2, 'big')
        view[8:IPV6_HEADER_LEN] = src + dst
        rest = (data[offset:] if scapy else data[offset:end]) if len(data) >= end else None
        return bytes(view), rest, cast('IPv6Address', ipaddress.ip_address(dst))

    def _ah_options(self, octets: 'bytearray') -> 'Optional[int]':
        """Zero the data of each option that may change en route, for :meth:`_ah_input`.

        With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, an RPL
        Option of type 0x63 keeps its data, since Scapy's ``RplOption`` has no
        ``optdata`` field for ``zero_mutable_fields`` to zero.

        Args:
            octets: A Hop-by-Hop or Destination Options header, zeroed in place.

        Returns:
            Where the address of a Home Address option starts, or :data:`None`
            where it has none.

        Raises:
            ProtocolError: Quietly, if an option runs past the header.

        """
        kept = Enum_Option.RPL_Option_0x63 if config.MIMIC == 'scapy' else None
        home, index = None, 2
        while index < len(octets):
            kind = octets[index]
            if kind == Enum_Option.Pad1:
                index += 1
                continue
            size = octets[index + 1] if index + 1 < len(octets) else -1
            if size < 0 or index + 2 + size > len(octets):
                raise ProtocolError(f'{self.alias}: [Opt {kind:#04x}] invalid length', quiet=True)
            # NOTE: The third-highest-order bit of the type marks data that may change (RFC 8200 s4.2).
            if kind & 0x20 and kind != kept:
                octets[index + 2:index + 2 + size] = bytes(size)
            elif kind == Enum_Option.Home_Address and size == 16:
                home = index + 2
            index += 2 + size
        return home

    def _ah_route(self, octets: 'bytearray', dst: 'bytes') -> 'bytes':
        """Rewrite a Routing header as it reads once its route is done, for :meth:`_ah_input`.

        Its ``n`` addresses read ``A[:n - s]``, then ``dst``, then
        ``A[n - s:n - 1]``, with ``s`` its Segments Left, then zero, and the
        final destination its last address, as :rfc:`4302` Appendix A2 has
        Type 0 and :rfc:`6275#section-6.4` Type 2 processed.

        Args:
            octets: The Routing header, rewritten in place.
            dst: Destination address of the IPv6 header.

        Returns:
            The final destination.

        Raises:
            ProtocolError: Quietly, if the Routing type is neither 0 nor 2, or
                its addresses or Segments Left are malformed.

        """
        kind, left = octets[2], octets[3]
        count = octets[1] // 2
        if kind not in (Enum_Routing.Source_Route, Enum_Routing.Type_2_Routing_Header):
            raise ProtocolError(f'{self.alias}: Routing type {kind} ahead of the Authentication Header '
                                f'has mutable fields RFC 4302 Appendix A2 does not define', quiet=True)
        if octets[1] % 2 or not count or left > count or (kind == Enum_Routing.Type_2_Routing_Header
                                                          and count != 1):
            raise ProtocolError(f'{self.alias}: Routing type {kind} malformed', quiet=True)
        if not left:
            return dst
        route = [bytes(octets[index:index + 16]) for index in range(8, 8 + 16 * count, 16)]
        done = count - left
        octets[8:8 + 16 * count] = b''.join(route[:done] + [dst] + route[done:count - 1])
        octets[3] = 0
        return route[-1]
