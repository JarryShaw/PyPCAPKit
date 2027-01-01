# -*- coding: utf-8 -*-
"""AH - Authentication Header
================================

.. module:: pcapkit.protocols.internet.ah.protocol

:mod:`pcapkit.protocols.internet.ah.protocol` contains
:class:`~pcapkit.protocols.internet.ah.protocol.AH`,
which implements the extractor for Authentication
Header (AH) [*]_, and the security association and
status types that verify its ICV. Its structure is
described as below:

======= ========= ======================= ===================================
Octets      Bits        Name                    Description
======= ========= ======================= ===================================
  0           0   ``ah.next``               Next Header
  1           8   ``ah.length``             Payload Length
  2          16   ``ah.reserved``           Reserved (must be zero)
  4          32   ``ah.spi``                Security Parameters Index (SPI)
  8          64   ``ah.seq``                Sequence Number Field
  12         96   ``ah.icv``                Integrity Check Value (ICV)
======= ========= ======================= ===================================

Integrity Verification
----------------------

Given an :class:`AHContext`, the ICV is verified over what
:rfc:`4302#section-3.3.3` has it cover: the enclosing IP layer as the receiver
sees it, this header with its ICV zeroed and any padding kept, everything after
it, and the high-order bits of an Extended Sequence Number. The IP layer gives
the first, as :meth:`IPv4._ah_input
<pcapkit.protocols.internet.ipv4.protocol.IPv4._ah_input>` and
:meth:`IPv6._ah_input <pcapkit.protocols.internet.ipv6.protocol.IPv6._ah_input>`
describe, and verifies each Authentication Header it carries once parsed.
The outcome is :attr:`ah.status <pcapkit.protocols.internet.ah.data.AH.status>`.

An ``AUTH_AES_*_GMAC`` ICV field holds an 8-octet IV ahead of the 16-octet tag
(:rfc:`4543` §4), and 4 octets of padding under IPv6 (:rfc:`4543` Errata ID
3643). Only the tag is zeroed, since §7 has the IV in the AAD, and the nonce is
the SA's salt and that IV (§3.2).

.. [*] https://en.wikipedia.org/wiki/IPsec

"""
import hmac
import ipaddress
from typing import TYPE_CHECKING, cast, overload

from pcapkit.const.esp.integrity import Integrity
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.const.ip_header import AH_HEADER_LEN
from pcapkit.corekit.context import ProtocolContext
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.ipsec import IntegritySuite, extend_sequence, split_sequence
from pcapkit.corekit.schema.short_read import cut_at, cut_on_its_own
from pcapkit.protocols.internet.ah.data import AH as Data_AH
from pcapkit.protocols.internet.ah.schema import AH as Schema_AH
from pcapkit.protocols.internet.ipsec.mimic import MIMIC_RULES
from pcapkit.protocols.internet.ipsec.protocol import IPsec
from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.utilities.compat import IntEnum
from pcapkit.utilities.conformance import Verdict, engine_verdict
from pcapkit.utilities.exceptions import ProtocolError, UnsupportedCall
from pcapkit.utilities.warnings import ProtocolWarning, warn, warn_missing_extra

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import IO, Any, Literal, NoReturn, Optional

    from pcapkit.corekit.protochain import ProtoChain
    from pcapkit.protocols.internet.ipv4.protocol import IPv4
    from pcapkit.protocols.internet.ipv6.protocol import IPv6
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['AH', 'AHStatus', 'AHAssociation', 'AHContext']


##############################################################################
# Verification status.
##############################################################################


class AHStatus(EnumLookup, IntEnum):
    """Outcome of verifying the ICV of an Authentication Header.

    ``get`` / ``get_all`` come from :class:`~pcapkit.corekit.enum.EnumLookup`;
    the class defines no ``_missing_``, so an unknown value raises
    :exc:`ValueError`.

    .. versionadded:: 1.11.0

    """

    #: The ICV verifies.
    VERIFIED = 0
    #: No Security Association matched the packet's SPI and destination. This
    #: is the expected state for a capture taken without keys, and is **not**
    #: an error.
    NO_SA = 1
    #: A Security Association matched, but the ICV does not verify, which
    #: warns with a :exc:`~pcapkit.utilities.warnings.ProtocolWarning`.
    AUTH_FAILED = 2
    #: Fewer octets were captured than the ICV covers, or the ICV field is
    #: shorter than the Security Association's ICV and any IV ahead of it.
    #: Warns as :attr:`AUTH_FAILED` does.
    TRUNCATED = 3
    #: A Security Association matched but its algorithm cannot be applied,
    #: as the optional |cryptography|_ dependency is missing. Warns as
    #: :attr:`AUTH_FAILED` does.
    UNSUPPORTED = 4
    #: The enclosing IP layer does not give what the ICV covers: there is
    #: none, it is a fragment (:rfc:`4302#section-3.4.1`), or a header ahead
    #: of this one has mutable fields :rfc:`4302` Appendix A does not define.
    NO_IP_HEADER = 5


##############################################################################
# Security Association.
##############################################################################


class AHAssociation:
    """An inbound AH Security Association, as far as verifying an ICV needs one.

    Args:
        spi: Security Parameters Index the SA applies to; :data:`None`
            matches any SPI.
        integrity: Integrity algorithm, see :meth:`IntegritySuite.get
            <pcapkit.corekit.ipsec.IntegritySuite.get>`. :attr:`Integrity.NONE
            <pcapkit.const.esp.integrity.Integrity.NONE>` is refused, as AH
            must have an integrity algorithm (:rfc:`7296#section-3.3.3`).
        integrity_key: Integrity keying material, its key checked as
            :meth:`IntegritySuite.check_key
            <pcapkit.corekit.ipsec.IntegritySuite.check_key>` checks it. For
            ``AUTH_AES_*_GMAC``, this is the key followed by the 4-octet salt,
            as IKEv2 splits its KEYMAT (:rfc:`4543` §5.4), unless ``salt`` is
            given separately.
        salt: Salt of the ``AUTH_AES_*_GMAC`` nonce (:rfc:`4543` §3.2), when
            not appended to ``integrity_key``.
        icv_length: Override for the ICV length, in octets, as for an ESP
            :class:`~pcapkit.protocols.internet.esp.protocol.SecurityAssociation`.
        destination: Destination address the SA applies to, matched against
            the packet's final destination. Must not be a :obj:`bool`.
        esn: Whether the SA uses Extended Sequence Numbers
            (:rfc:`4302#section-2.5.1`), whose high-order 32 bits are not
            transmitted; see :meth:`extend`.
        seq: Highest sequence number the SA has authenticated, ``T`` of
            :rfc:`4302` Appendix B2, from which :meth:`extend` infers the
            high-order bits.
        window: Size ``W`` of the anti-replay window, in packets, which
            Appendix B2 bounds at ``2**31``. Only :meth:`extend` uses it.
        seqh: High-order 32 bits of the SA's sequence numbers, which
            :meth:`extend` takes, rather than inferring them, with
            :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``: the ``esn``
            of a ``SecurityAssociation`` in Scapy's :file:`scapy/layers/ipsec.py`.
            0 is its default, and is the only value without ``esn``.

    Raises:
        ProtocolError: If ``integrity`` is ``NONE`` or one :mod:`pcapkit` does
            not implement, the key is of the wrong length for an AES MAC, the
            salt of the wrong length for the algorithm, ``icv_length`` is not
            positive, ``spi`` or ``seq`` does not fit,
            ``window`` is outside ``1`` to ``2**31``, ``seqh`` does not fit in
            32 bits, or is not 0 without ``esn``, ``destination`` is a
            :obj:`bool`, or ``icv_length`` is longer than the MAC's output,
            :attr:`IntegritySuite.mac_length
            <pcapkit.corekit.ipsec.IntegritySuite.mac_length>`, since the
            algorithm sets the ICV's length (:rfc:`4302#section-2.6`).
            ``AUTH_AES_*_GMAC`` also refuses an ``icv_length`` other than 16,
            as :rfc:`4543` §3.4 forbids truncating its tag.

    Important:
        The integrity key and salt are held in *private* attributes, exposed
        only through :attr:`integrity_key` and :attr:`salt`, and never copied
        into the AH data model or :meth:`~object.__repr__`.

    Note:
        :attr:`seq` is state that every packet the SA authenticates advances.
        A context holds its SAs by reference, so two extractions given the
        same SA share it.

    .. versionadded:: 1.11.0

    .. versionchanged:: 1.11.1

       ``icv_length`` longer than the MAC's output raises
       :exc:`~pcapkit.utilities.exceptions.ProtocolError` (:issue:`3670`).

    .. versionchanged:: 1.12.0

       Verifies ``AUTH_AES_*_GMAC``; new argument ``salt`` (:issue:`3652`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def integrity_key(self) -> 'bytes':
        """Integrity key, excluding any salt."""
        return self.__integrity_key__

    @property
    def salt(self) -> 'bytes':
        """Salt of the ``AUTH_AES_*_GMAC`` nonce, or empty for another algorithm."""
        return self.__salt__

    @property
    def icv_length(self) -> 'int':
        """Length of the ICV, in octets, short of any IV ahead of it and any padding."""
        if self.__icv_length__ is not None:
            return self.__icv_length__
        return self.integrity_suite.icv_length

    @property
    def seq(self) -> 'int':
        """Highest sequence number the SA has authenticated, ``T`` of :rfc:`4302` Appendix B2."""
        return self.__seq__

    ##########################################################################
    # Methods.
    ##########################################################################

    def matches(self, spi: 'int',
                destination: 'Optional[IPv4Address | IPv6Address]' = None) -> 'int':
        """Score how well the SA matches a packet.

        Args:
            spi: SPI read from the packet.
            destination: Final destination of the packet, if known.

        Returns:
            A non-negative score, where a higher score is a better match, or
            ``-1`` when the SA does not apply at all. An SA pinned to this
            exact SPI outranks a wildcard one, and an SA whose destination
            was confirmed outranks one whose destination is unconstrained.

        """
        if self.spi is not None and self.spi != spi:
            return -1

        score = 2 if self.spi is not None else 0
        if self.destination is not None:
            if destination is None:
                return score
            if self.destination != destination:
                return -1
            score += 1
        return score

    def unavailable(self) -> 'Optional[str]':
        """Say whether the SA's integrity algorithm can be applied at all.

        Returns:
            A reason the SA cannot be applied, or :data:`None` when it can.

        """
        reason = self.integrity_suite.unavailable(alias='AH')
        return None if reason is None else f'{reason} (pip install pypcapkit[crypto])'

    def extend(self, seq: 'int') -> 'int':
        """Recover the full sequence number of a packet from its Sequence Number field.

        Under Extended Sequence Numbers, the high-order 32 bits ``Seqh`` are
        chosen by :rfc:`4302` Appendix B2.2 from :attr:`seq` and
        :attr:`window`, see :func:`~pcapkit.corekit.ipsec.extend_sequence`;
        without, the field is the whole number.

        With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, they are
        :attr:`seqh` as is, as ``AuthAlgo.verify`` in Scapy's
        :file:`scapy/layers/ipsec.py` appends its SA's ``esn`` for every packet
        (:ref:`mimic-mode-ah`).

        Args:
            seq: Sequence Number field of the packet, ``Seql``.

        Returns:
            The full sequence number.

        Raises:
            ProtocolError: If ``seq`` does not fit in 32 bits.

        """
        if not 0 <= seq <= 0xFFFFFFFF:
            raise ProtocolError(f'AH: invalid sequence number: {seq!r} does not fit in 32 bits')
        if not self.esn:
            return seq
        if engine_verdict(MIMIC_RULES.esn) == Verdict.AS_IS:
            return (self.seqh << 32) | seq
        return extend_sequence(seq, top=self.__seq__, window=self.window)

    def advance(self, seq: 'int') -> 'None':
        """Record that a packet authenticated, moving :attr:`seq` up to it.

        This is :rfc:`4302` Appendix B2.1's update of ``T``; the bitmap of
        packets seen within the window is not kept, since anti-replay is not
        performed.

        Args:
            seq: Full sequence number of the packet, as :meth:`extend` gives it.

        Raises:
            ProtocolError: If ``seq`` does not fit in 32 bits, or in 64 with
                :attr:`esn`.

        """
        split_sequence(seq, esn=self.esn, alias='AH')
        self.__seq__ = max(self.__seq__, seq)  # type: int

    def compute_icv(self, message: 'bytes', seq: 'int', *, iv: 'bytes' = b'') -> 'bytes':
        """Compute the ICV over the octets of a packet it covers.

        Args:
            message: What :rfc:`4302#section-3.3.3` has the ICV cover, short of
                the high-order 32 bits of an Extended Sequence Number, which
                are appended to it (:rfc:`4302#section-3.3.3.2.2`).
            seq: Full sequence number, see :meth:`extend`.
            iv: IV the ICV field carries ahead of the ICV, which ends the
                ``AUTH_AES_*_GMAC`` nonce (:rfc:`4543` §3.2), or empty for
                another algorithm.

        Returns:
            The truncated ICV.

        Raises:
            ProtocolError: If ``seq`` does not fit, ``iv`` is of the wrong
                length for the algorithm, or |cryptography|_ is needed and
                unavailable.

        .. versionchanged:: 1.12.0

           New argument ``iv`` (:issue:`3652`).

        """
        _, high = split_sequence(seq, esn=self.esn, alias='AH')
        return self.integrity_suite.compute(message + high, key=self.__integrity_key__,
                                            length=self.icv_length, alias='AH',
                                            salt=self.__salt__, iv=iv)

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, spi: 'Optional[int]' = None, *,
                 integrity: 'Integrity | str | int',
                 integrity_key: 'bytes',
                 salt: 'Optional[bytes]' = None,
                 icv_length: 'Optional[int]' = None,
                 destination: 'Optional[IPv4Address | IPv6Address | str | int | bytes]' = None,
                 esn: 'bool' = False,
                 seq: 'int' = 0,
                 window: 'int' = 64,
                 seqh: 'int' = 0) -> 'None':
        if spi is not None and not 0 <= spi <= 0xFFFFFFFF:
            raise ProtocolError(f'AH: invalid SPI: {spi!r}')
        if not 1 <= window <= 0x80000000:
            raise ProtocolError(f'AH: invalid window: {window!r} packets is outside 1 to 2**31 '
                                f'(RFC 4302 Appendix B2)')
        if not 0 <= seqh <= 0xFFFFFFFF:
            raise ProtocolError(f'AH: invalid high-order sequence number: {seqh!r} does not fit '
                                f'in 32 bits')
        if seqh and not esn:
            raise ProtocolError(f'AH: invalid high-order sequence number: {seqh!r} needs '
                                f'Extended Sequence Numbers')
        if isinstance(destination, bool):
            # NOTE: As for ESP's, ``True`` would otherwise become ``IPv4Address('0.0.0.1')``.
            raise ProtocolError(
                f'AH: invalid destination: must not be a bool, not {destination!r} -- '
                f'pass int({destination!r}) if the numeric value is what is wanted')

        #: Optional[int]: Security Parameters Index, or :data:`None` for any.
        self.spi = spi
        #: IntegritySuite: How to apply the integrity algorithm.
        self.integrity_suite = IntegritySuite.get(integrity, alias='AH')
        #: Integrity: Integrity algorithm, i.e. its IKEv2 transform.
        self.integrity = self.integrity_suite.integrity
        #: Optional[IPv4Address | IPv6Address]: Final destination address.
        self.destination = ipaddress.ip_address(destination) if destination is not None else None
        #: bool: Whether the SA uses Extended Sequence Numbers.
        self.esn = esn
        #: int: Size of the anti-replay window, in packets.
        self.window = window
        #: int: High-order 32 bits of the sequence numbers, Scapy's ``esn``.
        self.seqh = seqh

        if self.integrity is Integrity.NONE:
            raise ProtocolError("AH: invalid integrity algorithm: AH must be used with an "
                                "integrity algorithm (RFC 7296 s3.3.3), not 'NONE'")
        if (self.integrity_suite.mac == 'gmac' and icv_length is not None
                and icv_length != self.integrity_suite.icv_length):
            raise ProtocolError(f'AH: invalid ICV length: {self.integrity.name} needs '
                                f'{self.integrity_suite.icv_length} octets, untruncated '
                                f'(RFC 4543 s3.4), got {icv_length!r}')

        split_sequence(seq, esn=esn, alias='AH')
        self.__seq__ = seq

        material, salt_length = bytes(integrity_key), self.integrity_suite.salt_length
        if salt is None:
            # NOTE: RFC 4543 s5.4: the KEYMAT's last four octets are the salt.
            split = len(material) - salt_length if 0 < salt_length < len(material) else len(material)
            material, salt = material[:split], material[split:]
        if len(salt) != salt_length:
            raise ProtocolError(f'AH: invalid salt: {self.integrity.name} needs {salt_length} octets, '
                                f'got {len(salt)!r}')
        self.__salt__ = bytes(salt)
        self.__integrity_key__ = material
        self.integrity_suite.check_key(self.__integrity_key__, alias='AH')

        if icv_length is not None and icv_length < 1:
            raise ProtocolError(f'AH: invalid ICV length: {icv_length!r}')
        # NOTE: RFC 4302 s2.6: the algorithm sets the ICV's length, which its MAC's output caps.
        if icv_length is not None and icv_length > self.integrity_suite.mac_length:
            raise ProtocolError(f'AH: invalid ICV length: {icv_length!r} octets is longer than the '
                                f'{self.integrity_suite.mac_length}-octet MAC of {self.integrity.name} '
                                f'(RFC 4302 s2.6)')
        self.__icv_length__ = icv_length

        unavailable = self.unavailable()
        if unavailable is not None:
            warn(f'{unavailable}; AH ICVs for SPI '
                 f'{"any" if self.spi is None else f"{self.spi:#010x}"} will be reported as '
                 f'unsupported', ProtocolWarning)

    def __repr__(self) -> 'str':
        """Representation of the SA, free of any key material."""
        spi = 'any' if self.spi is None else f'{self.spi:#010x}'
        dst = '' if self.destination is None else f' dst={self.destination!s}'
        return f'<AHAssociation spi={spi} integrity={self.integrity.name} icv={self.icv_length}{dst}>'


class AHContext(ProtocolContext):
    """Caller supplied Security Association context for :class:`AH`.

    Args:
        *associations: Security Associations to make available to the
            parser, in order of preference for otherwise equal matches.

    .. versionadded:: 1.11.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def associations(self) -> 'tuple[AHAssociation, ...]':
        """Registered Security Associations."""
        return tuple(self.__associations__)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["AH"]]':
        """Index ID of the protocol this context applies to."""
        return ('AH',)

    def register(self, association: 'AHAssociation') -> 'None':
        """Add a Security Association to the context.

        Args:
            association: Security Association to add.

        Raises:
            ProtocolError: If ``association`` is not an :class:`AHAssociation`.

        """
        if not isinstance(association, AHAssociation):
            raise ProtocolError(f'AH: not a security association: {association!r}')
        self.__associations__.append(association)

    def match(self, spi: 'int',
              destination: 'Optional[IPv4Address | IPv6Address]' = None) -> 'Optional[AHAssociation]':
        """Find the Security Association that best fits a packet.

        Args:
            spi: SPI read from the packet.
            destination: Final destination of the packet, if known.

        Returns:
            The best matching SA, or :data:`None` when none applies.

        """
        best = None  # type: Optional[AHAssociation]
        best_score = -1
        for association in self.__associations__:
            score = association.matches(spi, destination)
            if score > best_score:
                best, best_score = association, score
        return best

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, *associations: 'AHAssociation') -> 'None':
        self.__associations__ = []  # type: list[AHAssociation]
        for association in associations:
            self.register(association)

    def __repr__(self) -> 'str':
        """Representation of the context, free of any key material."""
        return f'<AHContext associations={len(self.__associations__)}>'


##############################################################################
# Protocol.
##############################################################################


class AH(IPsec[Data_AH, Schema_AH], IPv6_Ext[Data_AH, Schema_AH],
         schema=Schema_AH, data=Data_AH):
    """This class implements Authentication Header.

    Double-inherited (:issue:`917`): :class:`~pcapkit.protocols.internet.ah.protocol.AH` is both a member
    of the IPsec family and an IPv6 extension header. IANA's *IPv6 Extension Header
    Types* registry lists it at 51 (:rfc:`4302#section-3.1.1` has it appear
    after the hop-by-hop, routing and fragmentation extension headers in the
    IPv6 header chain), and
    :class:`~pcapkit.const.ipv6.extension_header.ExtensionHeader` agrees. The
    same section places it after the IP header and before the next-layer
    protocol under IPv4, so it also travels directly as an IPv4 payload, which
    is what qualifies it for a base besides
    :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`.
    :class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec` comes first so that its
    :meth:`~pcapkit.protocols.internet.ipsec.protocol.IPsec.id` takes precedence.

    .. versionchanged:: 1.5.0

       A rebuild writes the reserved field back as captured rather than as
       zero (:issue:`1327`).

    .. versionchanged:: 1.6.0

       ``next`` of :meth:`make` takes a member or an :class:`int` code,
       resolved with the enumeration's ``get``; a name, a :obj:`bool`, or a
       code that does not fit in one octet raises
       :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than
       resolving against an enumeration inferred from the caller's frame or
       writing a different value (:issue:`2594`).

    .. versionremoved:: 1.6.0

       The ``next_default``, ``next_namespace`` and ``next_reversed``
       arguments of :meth:`make`; resolve a name with
       :meth:`~pcapkit.protocols.protocol.Protocol.resolve_index` first
       (:issue:`2594`).

    .. versionchanged:: 1.11.0

       Under an :class:`AHContext`, the ICV is verified and the outcome
       recorded as ``status``, ``error`` and ``esn`` (:issue:`2965`). One left
       unverified because |cryptography|_ is not installed warns a
       :exc:`~pcapkit.utilities.warnings.MissingExtraWarning` naming
       ``pip install pypcapkit[crypto]`` (:issue:`3659`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Authentication Header"]':
        """Name of corresponding protocol."""
        return 'Authentication Header'

    @property
    def alias(self) -> 'Literal["AH"]':
        """Acronym of corresponding protocol.

        Spelled out rather than left to
        :attr:`Protocol.alias <pcapkit.protocols.protocol.Protocol.alias>`'s
        class-name default, because
        :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext` sits between
        this class and that default in the MRO and carries its own
        ``'IPv6-Ext'`` (:issue:`917`). Inheriting it would rename
        this header in every :class:`~pcapkit.corekit.protochain.ProtoChain`
        string and in :meth:`IPv6._decode_next_layer
        <pcapkit.protocols.internet.ipv6.protocol.IPv6._decode_next_layer>`'s packet
        dict key.

        """
        return 'AH'

    @property
    def length(self) -> 'int':
        """Header length of current protocol."""
        return self._info.length

    @property
    def payload(self) -> 'ProtocolBase | NoReturn':
        """Payload of current instance.

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'payload'")
        return super().payload

    @property
    def protocol(self) -> 'Optional[str] | NoReturn':
        """Name of next layer protocol (if any).

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'protocol'")
        return super().protocol

    @property
    def protochain(self) -> 'ProtoChain | NoReturn':
        """Protocol chain of current instance.

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'protochain'")
        return super().protochain

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, *, version: 'Literal[4, 6]' = 4,  # pylint: disable=arguments-differ,unused-argument
             extension: bool = False, **kwargs: 'Any') -> 'Data_AH':
        """Read Authentication Header.

        Structure of AH header [:rfc:`4302`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | Next Header   |  Payload Len  |          RESERVED             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                 Security Parameters Index (SPI)               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                    Sequence Number Field                      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                Integrity Check Value-ICV (variable)           |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            version: IP protocol version.
            extension: If the protocol is used as an IPv6 extension header.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If Payload Length describes fewer octets than the
                fixed fields (:rfc:`4302#section-2.2`). Parsed on its own, one
                the cut left as zero is the short read's (:issue:`2880`).

        Notes:
            Under an :class:`AHContext`, ``status`` is
            :attr:`~AHStatus.NO_SA` if no Security Association has the SPI,
            and :attr:`~AHStatus.NO_IP_HEADER` otherwise, until the enclosing
            IP layer verifies the ICV over its header once parsed, see
            :meth:`_verify_icv`.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        # NOTE: A Payload Length read below the fixed fields is refused as a whole header's is;
        # on its own, one the cut left as zero is the short read's (#2880).
        if (schema.len + 2) * 4 < AH_HEADER_LEN and not cut_on_its_own(schema, 'len'):
            raise ProtocolError(f'{self.alias}: invalid payload length: {schema.len}')

        ah = Data_AH(
            next=schema.next,
            length=(schema.len + 2) * 4,
            reserved=schema.reserved,
            spi=schema.spi,
            seq=schema.seq,
            icv=schema.icv,
        )

        context = self._get_context(AHContext)
        if context is not None:
            # NOTE: Provisional, as the ICV covers the enclosing IP layer's header, which
            # verifies it once parsed (#2965).
            if context.match(ah.spi) is None:
                self._record_status(ah, AHStatus.NO_SA, f'{self.alias}: no security association '
                                                        f'for SPI {ah.spi:#010x}')
            else:
                self._record_status(ah, AHStatus.NO_IP_HEADER, f'{self.alias}: no enclosing IP '
                                                               f'layer, whose header the ICV covers')

        if extension:
            # NOTE: As an IPv6 extension header the upper layer belongs to the enclosing
            # IPv6 header, so hold NoPayload here so that membership does not raise (#2484).
            self._next = NoPayload.from_fields()  # pylint: disable=attribute-defined-outside-init
            return ah
        # NOTE: The payload is the rest of the parent's, so a frame's cut the parent handed on is handed on in turn
        # (#2689); so is the packet info, as from ESP, so a UDP knows its IP layer by its ``src`` (#3947).
        return self._decode_next_layer(ah, schema.next, length - ah.length, packet=kwargs.get('packet'),
                                       declared=False)

    def make(self, *,
             next: 'Enum_TransType | int' = Enum_TransType.UDP,
             reserved: 'int' = 0,
             spi: 'int' = 0,
             seq: 'int' = 0,
             icv: 'bytes' = b'',
             payload: 'bytes | ProtocolBase | Schema' = b'',
             payload_length: 'Optional[int]' = None,
             version: 'Literal[4, 6]' = 4,
             extension: 'bool' = False,
             **kwargs: 'Any') -> 'Schema_AH':
        """Make (construct) packet data.

        Without ``payload_length``, the ICV field is ``icv`` and the fewest
        zero octets that make the header a multiple of 32 bits under IPv4 or
        64 bits under IPv6 (:rfc:`4302#section-2.6`);
        :rfc:`4302#section-3.3.3.2.1` leaves the padding's content to the
        sender. Payload Length counts the padding (:rfc:`4302#section-2.2`),
        and a parse reads it back as part of ``icv``.

        Args:
            next: Next header type.
            reserved: Reserved field; zero on send per :rfc:`4302#section-2.3`,
                but written as given so that a parsed header rebuilds unchanged.
            spi: Security Parameters Index.
            seq: Sequence Number Field.
            icv: Integrity Check Value (ICV), with any padding already in it
                kept as given.
            payload: Payload of current instance.
            payload_length: Payload Length, in 32-bit words minus 2; computed
                from the padded ICV when omitted. When given, it must describe
                ``icv`` exactly, and no padding is added, so that
                :meth:`_make_data` rebuilds a parsed header as captured,
                aligned or not.
            version: Version of the IP header carrying this one, which sets
                the alignment :rfc:`4302#section-3.3.3.2.1` pads the ICV to.
            extension: If the header is an IPv6 extension header, aligned for
                IPv6 whatever ``version`` says, since :meth:`__post_init__`
                always passes ``version`` its default of ``4``.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``next`` is a name, a :obj:`bool`, or a member
                or code that does not fit in one octet, ``version`` is neither
                ``4`` nor ``6``, the padded ICV is too long for Payload Length
                to count, or ``payload_length`` does not fit in one octet or
                does not describe ``icv`` exactly.

        .. versionchanged:: 1.5.0

           Takes ``reserved`` ahead of ``spi`` (:issue:`1327`), which shifts
           every later positional argument.

        .. versionchanged:: 1.7.0

           Pads ``icv`` to the alignment ``version`` and ``extension`` set,
           where it cut the octets past a multiple of 32 bits, and refuses an
           ICV too long for Payload Length, where it wrapped the field; takes
           ``payload_length`` (:issue:`2886`).

        """
        next_value = self._make_index(next, Enum_TransType, bits=8, name='next header')
        if version not in (4, 6):
            raise ProtocolError(f'{self.alias}: invalid version: must be 4 or 6, not {version!r}')

        if payload_length is None:
            # NOTE: RFC 4302 s2.6 pads the header to 4 octets under IPv4 and 8 under IPv6.
            align = 8 if extension or version == 6 else 4
            field = icv + bytes(-(AH_HEADER_LEN + len(icv)) % align)
            length = (AH_HEADER_LEN + len(field)) // 4 - 2
            if length > 0xff:
                most = (0xff + 2) * 4 // align * align - AH_HEADER_LEN
                raise ProtocolError(f'{self.alias}: invalid ICV length: must be at most {most} octets '
                                    f'under IPv{6 if align == 8 else 4}, not {len(icv)}')
        else:
            # NOTE: RFC 4302 s3.3.3.2.1 prohibits padding past the minimum, so a given
            # length adds none: it describes the field ``icv`` already is.
            length = self._make_uint(payload_length, bits=8, name='payload length')
            if (length + 2) * 4 - AH_HEADER_LEN != len(icv):
                raise ProtocolError(f'{self.alias}: invalid payload length: must describe the '
                                    f'{len(icv)}-octet ICV exactly, not {length}')
            field = icv

        return Schema_AH(
            next=next_value,
            len=length,
            reserved=reserved,
            spi=spi,
            seq=seq,
            icv=field,
            payload=payload,
        )

    @classmethod
    def id(cls) -> 'tuple[Literal["AH"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('AH',)

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.AH  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    @overload
    def __post_init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., *,  # pylint: disable=arguments-differ
                      version: 'Literal[4, 6]' = ..., extension: 'bool' = ...,
                      **kwargs: 'Any') -> 'None': ...
    @overload
    def __post_init__(self, **kwargs: 'Any') -> 'None': ...  # pylint: disable=arguments-differ

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None, length: 'Optional[int]' = None, *,  # pylint: disable=arguments-differ
                      version: 'Literal[4, 6]' = 4, extension: 'bool' = False,
                      **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            version: IP protocol version.
            extension: If the protocol is used as an IPv6 extension header.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            For construction arguments, please refer to :meth:`self.make <AH.make>`.

        """
        #: bool: If the protocol is used as an IPv6 extension header.
        self._extf = extension

        # call super __post_init__
        super().__post_init__(file, length, version=version, extension=extension, **kwargs)  # type: ignore[arg-type]

    def __length_hint__(self) -> 'Literal[20]':
        """Return an estimated length for the object."""
        return 20

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_AH') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, and ``payload_length``.

        .. versionchanged:: 1.13.0

           A ``data`` without ``length`` leaves the Payload Length to
           :meth:`make`, which computes it, rather than raising
           :exc:`AttributeError` (:issue:`4078`).

           Derived from :attr:`__rebuild_aliases__` but for ``payload_length``, so a
           field absent from ``data`` is left out, for :meth:`make`'s default, and a
           ``version`` or ``extension`` a hand-edited ``data`` adds takes effect
           (:issue:`4407`).

        """
        # NOTE: A Payload Length the cut left as zero is the short read's, not one read (#2880), so ``make``
        # computes one, as without ``length`` (#4078), and the cut back drops it with the octets past the capture.
        record = cut_at(data)
        computed = record is not None and record.field in ('next', 'len') or getattr(data, 'length', None) is None
        # NOTE: Written as captured, so that a header not aligned for the IP version
        # carrying it is not padded on a rebuild (#2886).
        return {**super()._make_data(data), 'payload_length': None if computed else data.length // 4 - 2}

    def _record_status(self, ah: 'Data_AH', status: 'AHStatus', error: 'Optional[str]', *,
                       esn: 'Optional[int]' = None) -> 'None':
        """Record the outcome of verifying the ICV in ``ah``.

        Args:
            ah: Data model to record it in.
            status: Outcome.
            error: Why the ICV did not verify, or :data:`None` when it did.
            esn: Full Extended Sequence Number, when the SA uses them.

        """
        if status in (AHStatus.AUTH_FAILED, AHStatus.TRUNCATED, AHStatus.UNSUPPORTED):
            warn(cast('str', error), ProtocolWarning)
        ah.__update__(status=status, error=error, esn=esn)

    def _verify_icv(self, ip: 'IPv4 | IPv6') -> 'None':
        """Verify the ICV over the IP layer ``ip`` that carries this header.

        ``ip`` calls this once parsed, for each Authentication Header it
        carries, and gives what :rfc:`4302#section-3.3.3` has the ICV cover
        ahead of this header with ``_ah_input``. The outcome replaces the one
        :meth:`read` recorded. Without an :class:`AHContext`, nothing is
        verified.

        Args:
            ip: IPv4 or IPv6 layer carrying this header.

        Warns:
            MissingExtraWarning: If the SA's integrity algorithm needs
                |cryptography|_ and it is not installed, the first time the
                ``crypto`` extra is needed
                (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

        """
        context = self._get_context(AHContext)
        if context is None:
            return
        info = self._info
        spi = info.spi

        refused = None  # type: Optional[str]
        try:
            before, rest, destination = ip._ah_input(self)  # pylint: disable=protected-access
        except ProtocolError as exc:
            before, rest, destination, refused = b'', None, None, str(exc)

        association = context.match(spi, destination)
        if association is None:
            self._record_status(info, AHStatus.NO_SA, f'{self.alias}: no security association for '
                                                      f'SPI {spi:#010x}')
            return
        if refused is not None:
            self._record_status(info, AHStatus.NO_IP_HEADER, refused)
            return

        full = association.extend(info.seq)
        esn = full if association.esn else None
        iv_length, icv_length = association.integrity_suite.iv_length, association.icv_length
        if iv_length + icv_length > len(info.icv):
            fields = f'{iv_length}-octet IV and ' if iv_length else ''
            self._record_status(info, AHStatus.TRUNCATED, f'{self.alias}: ICV too short: {len(info.icv)} '
                                f'octets, shorter than the {fields}{icv_length}-octet ICV the security '
                                f'association declares', esn=esn)
            return
        if rest is None or len(rest) < self.length:
            self._record_status(info, AHStatus.TRUNCATED, f'{self.alias}: packet too short: fewer octets '
                                f'captured than the ICV covers', esn=esn)
            return
        unavailable = association.unavailable()
        if unavailable is not None:
            warn_missing_extra('crypto', f"AH's {association.integrity.name} needs the optional "
                                         '"cryptography" dependency, which is not installed')
            self._record_status(info, AHStatus.UNSUPPORTED, unavailable, esn=esn)
            return

        # NOTE: Only the ICV is zeroed, keeping any padding after it (RFC 4302 s3.3.3) and an IV
        # ahead of it, which RFC 4543 s7 puts in GMAC's AAD.
        start = AH_HEADER_LEN + iv_length
        message = before + rest[:start] + bytes(icv_length) + rest[start + icv_length:]
        icv = association.compute_icv(message, full, iv=info.icv[:iv_length])
        if not hmac.compare_digest(icv, info.icv[iv_length:iv_length + icv_length]):
            self._record_status(info, AHStatus.AUTH_FAILED, f'{self.alias}: integrity check value does '
                                f'not verify for SPI {spi:#010x} sequence {full}', esn=esn)
            return
        association.advance(full)
        self._record_status(info, AHStatus.VERIFIED, None, esn=esn)
