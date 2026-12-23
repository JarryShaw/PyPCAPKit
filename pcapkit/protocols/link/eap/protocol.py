# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""EAP - Extensible Authentication Protocol
==============================================

.. module:: pcapkit.protocols.link.eap.protocol

:mod:`pcapkit.protocols.link.eap.protocol` contains
:class:`~pcapkit.protocols.link.eap.protocol.EAP` only,
which implements the extractor for the Extensible Authentication Protocol
(EAP) [*]_ packet of :rfc:`3748`, whose structure is described as below:

.. table::

   ====== ===== ===================== =========================================
   Octets Bits  Name                  Description
   ====== ===== ===================== =========================================
   0          0 ``eap.code``          Code
   ------ ----- --------------------- -----------------------------------------
   1          8 ``eap.identifier``    Identifier
   ------ ----- --------------------- -----------------------------------------
   2         16 ``eap.length``        Length of the packet
   ------ ----- --------------------- -----------------------------------------
   4         32 ``eap.type``          Type (Request and Response)
   ------ ----- --------------------- -----------------------------------------
   5         40 ``eap.data``          Type-Data, or Data
   ====== ===== ===================== =========================================

.. [*] https://en.wikipedia.org/wiki/Extensible_Authentication_Protocol

"""
import collections
import operator
from collections.abc import Mapping
from typing import TYPE_CHECKING

from pcapkit.const.eap.code import Code as Enum_Code
from pcapkit.const.eap.method_type import MethodType as Enum_MethodType
from pcapkit.const.eapol.packet_type import PacketType as Enum_PacketType
from pcapkit.corekit.schema.short_read import cut_at, field_cut
from pcapkit.protocols.link.eap.const import EXPANDED_NAK, TEXT_RULES
from pcapkit.protocols.link.eap.data import EAP as Data_EAP
from pcapkit.protocols.link.eap.data import Expanded as Data_Expanded
from pcapkit.protocols.link.eap.data import ExpandedNak as Data_ExpandedNak
from pcapkit.protocols.link.eap.data import ExpandedType as Data_ExpandedType
from pcapkit.protocols.link.eap.data import MD5Challenge as Data_MD5Challenge
from pcapkit.protocols.link.eap.data import Nak as Data_Nak
from pcapkit.protocols.link.eap.data import Text as Data_Text
from pcapkit.protocols.link.eap.schema import EAP as Schema_EAP
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.protocol import _layout
from pcapkit.utilities.conformance import Rule, Rules, engine_verdict, report
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Optional, Union

    from typing_extensions import Literal

    from pcapkit.protocols.link.eap.data import TypeData as Data_TypeData

    #: Parser of a Type-Data registered as a callable -- the Type and the
    #: Type-Data's octets, to its data model.
    TypeParser = Callable[[Enum_MethodType, bytes], Data_TypeData]
    #: Constructor of a Type-Data registered as a callable -- the Type and a data
    #: model or a mapping of its fields, to the Type-Data's octets.
    TypeConstructor = Callable[[Enum_MethodType, Union[Data_TypeData, 'Mapping[str, Any]']], bytes]

__all__ = ['EAP']


def _wireshark_identity(data: 'bytes') -> 'bool':
    """Whether Wireshark flags an Identity's Type-Data breaking none of its text rules.

    Args:
        data: The Type-Data.

    Returns:
        :data:`True` where an octet of it is not printable ASCII, a null or one
        not UTF-8 among them, as ``dissect_eap`` in
        :file:`epan/dissectors/packet-eap.c` flags it; :data:`False` otherwise.

    """
    if all(0x20 <= octet < 0x7F for octet in data):
        return False
    # Wireshark spares the identity dissect_eap_identity_3gpp in packet-eap.c takes for an
    # Encrypted IMSI: a null, then printable ASCII whose second token split at commas opens
    # CertificateSerialNumber= in any letter case. Its realm and MCC/MNC checks past that
    # decide only what it decodes, by 3GPP TS 23.003, which this module does not follow.
    tokens = data[1:].split(b',')
    if (len(data) >= 2 and data[0] == 0 and all(0x20 <= octet < 0x7F for octet in data[1:])
            and len(tokens) >= 2 and tokens[1].lower().startswith(b'certificateserialnumber=')):
        return False
    return True


def _wireshark_typed_bare(typed: 'bool', untyped: 'bool', bare: 'bool') -> 'bool':
    """Whether Wireshark refuses a Length below 4: a Request or a Response whose packet ends there.

    Args:
        typed: Whether the Code is a Request or a Response.
        untyped: Whether it is a Success or a Failure.
        bare: Whether the packet ends after the Length.

    """
    return typed and bare


def _scapy_bare_typed(typed: 'bool', untyped: 'bool', bare: 'bool') -> 'bool':
    """Whether Scapy 2.8.0 refuses a Length below 4: a packet ending there that is not a Success or a Failure.

    Args:
        typed: Whether the Code is a Request or a Response.
        untyped: Whether it is a Success or a Failure.
        bare: Whether the packet ends after the Length.

    """
    return bare and not untyped


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark's
#: ``dissect_eap`` (:file:`epan/dissectors/packet-eap.c`) and Scapy 2.8.0's ``EAP``
#: (:file:`scapy/layers/eap.py`), as DPKT has no EAP (:ref:`mimic-mode-eap`).
#: A predicate is called with what its site reads of the octets.
_MIMIC_RULES = Rules(
    # A Length below 4, given whether the Code is a Request or a Response, whether it is a Success
    # or a Failure, and whether the packet ends there, where Wireshark reads the Type of the first
    # and Scapy of all but the second, and each throws on finding none.
    Rule('length', 'wireshark', 'refuse', when=_wireshark_typed_bare),
    Rule('length', 'scapy', 'refuse', when=_scapy_bare_typed),
    Rule('length', 'scapy', 'accept'),
    # A Request or a Response of no Type, given whether the packet ends after the Length.
    Rule('type', 'wireshark', 'refuse', when=bool),
    Rule('type', 'wireshark', 'accept'),
    Rule('type', 'scapy', 'refuse', when=bool),
    Rule('type', 'scapy', 'accept'),
    # A Success or a Failure carrying data, a Nak in a Request, and a Nak's invalid types.
    Rule('eap', ('wireshark', 'scapy'), 'accept'),
    # A text Type-Data breaking its rules, given whether it is an Identity's, which Wireshark flags.
    Rule('text', 'scapy', 'accept'),
    Rule('text', 'wireshark', 'accept', when=operator.not_),
    # An Identity's Type-Data breaking none of them, given the Type-Data.
    Rule('identity', 'wireshark', 'flag', when=_wireshark_identity),
)


class EAP(Link[Data_EAP, Schema_EAP],
          schema=Schema_EAP, data=Data_EAP):
    """This class implements Extensible Authentication Protocol.

    The packet is dispatched from :attr:`EAPOL.__proto__
    <pcapkit.protocols.link.eapol.protocol.EAPOL.__proto__>` at Packet Type
    EAPOL-EAP, and parses on its own from the octets of an EAP packet, as
    another carrier hands them over.

    A Request or a Response carries a Type, and its Type-Data is decoded by the
    parser :attr:`self.__type__ <pcapkit.protocols.link.eap.protocol.EAP.__type__>`
    registers for the Type, and kept as raw octets where there is none, or where
    it refuses them. The Data of any other packet is kept as raw octets. The
    packet ends with its data, so it carries no next layer, and the octets past
    the Length field are kept as
    :attr:`~pcapkit.protocols.link.eap.schema.EAP.trailer`, which
    :rfc:`3748#section-4` treats as data link layer padding.

    .. versionadded:: 1.12.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Type to Type-Data method mapping, see :meth:`read` and :meth:`make`. A
    #: :obj:`str` value names the methods ``_read_type_${name}`` and
    #: ``_make_type_${name}``, any other value is a ``(parser, constructor)``
    #: pair; a Type with no entry is read by :meth:`_read_type_unknown`. An
    #: entry is registered with :meth:`register_type` and
    #: :func:`~pcapkit.foundation.registry.protocols.link.register_eap_type`.
    __type__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_MethodType.Identity: 'text',                        # [RFC 3748]
            Enum_MethodType.Notification: 'text',                    # [RFC 3748]
            Enum_MethodType.Legacy_Nak: 'nak',                       # [RFC 3748]
            Enum_MethodType.MD5_Challenge: 'md5_challenge',          # [RFC 3748]
            Enum_MethodType.One_Time_Password: 'text',               # [RFC 3748]
            Enum_MethodType.Generic_Token_Card: 'text',              # [RFC 3748]
            Enum_MethodType.Reserved_for_the_Expanded_Type: 'expanded',  # [RFC 3748]
        },
    )  # type: DefaultDict[Enum_MethodType | int, str | tuple[TypeParser, TypeConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Extensible Authentication Protocol"]':
        """Name of current protocol."""
        return 'Extensible Authentication Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the whole packet."""
        return max(self._info.length, 4)

    @property
    def code(self) -> 'Enum_Code':
        """Code of current packet."""
        return self._info.code

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_EAP':  # pylint: disable=unused-argument
        """Read Extensible Authentication Protocol.

        Structure of EAP packet [:rfc:`3748`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Code      |  Identifier   |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |  Type-Data ...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: On a construction, as the warnings below are.

        Warns:
            ProtocolWarning: On a parse or a rebuild, if the Length is below
                the Code, Identifier and Length fields, which it counts
                (:rfc:`3748#section-4`); if a Request or a Response has no Type
                (:rfc:`3748#section-4.1`); if a Success or a Failure carries
                data (:rfc:`3748#section-4.2`); if a Request is a Nak or an
                Expanded Nak, valid in a Response only (:rfc:`3748#section-5`);
                or if a Type-Data breaks its Type's format, as
                :meth:`_check_type_data` checks. Each is read on, as
                :func:`~pcapkit.utilities.conformance.nonconforming` reads on,
                and :envvar:`PCAPKIT_MIMIC` follows each engine, as
                :ref:`mimic-mode-eap` tabulates.

        """
        schema = self.__header__

        # NOTE: A capture cut leaves the Length, the Type and the data as zeros it did not
        # read, so the check of each it ends before or inside is the short read's to skip.
        typed = schema.code in (Enum_Code.Request, Enum_Code.Response)
        # NOTE: Wireshark and Scapy read a Type from the octet past the first four, the
        # trailer's first here, and throw where there is none.
        bare = not schema.trailer
        if not field_cut(schema, 'length') and schema.length < 4:
            untyped = schema.code in (Enum_Code.Success, Enum_Code.Failure)
            report(f'{self.alias}: invalid length: {schema.length}',
                   verdict=engine_verdict(_MIMIC_RULES, 'length', typed, untyped, bare))
        elif not field_cut(schema, 'type') and typed and schema.type is None:
            report(f'{self.alias}: {schema.code!r} has no Type', verdict=engine_verdict(_MIMIC_RULES, 'type', bare))
        if schema.code in (Enum_Code.Success, Enum_Code.Failure) and schema.data:
            report(f'{self.alias}: {schema.code!r} carries {len(schema.data)} octet(s) of data',
                   verdict=engine_verdict(_MIMIC_RULES, 'eap'))
        if schema.code == Enum_Code.Request and (
                schema.type == Enum_MethodType.Legacy_Nak
                or (schema.type == Enum_MethodType.Reserved_for_the_Expanded_Type
                    and schema.data[:7] == EXPANDED_NAK)):
            report(f'{self.alias}: a Nak in a Request', verdict=engine_verdict(_MIMIC_RULES, 'eap'))

        data = schema.data  # type: Union[Data_TypeData, bytes]
        if schema.type is not None:
            if not field_cut(schema, 'data'):
                self._check_type_data(schema.code, schema.type, schema.data)
            parser, _ = self._lookup_type(schema.type)
            try:
                with CaughtByCaller(ProtocolError):
                    data = parser(schema.type, schema.data)
            except ProtocolError:
                data = schema.data

        eap = Data_EAP(
            code=schema.code,
            identifier=schema.identifier,
            length=schema.length,
            type=schema.type,
            data=data,
        )

        # NOTE: Octets captured past the Length field, Ethernet's padding among them,
        # belong to this layer, as L2TPv2 keeps its own (#1455).
        if schema.trailer:
            eap.__update__([
                ('trailer', schema.trailer),
            ])
        return self._decode_next_layer(eap, -1, 0)

    def make(self, *,
             code: 'Enum_Code | int' = Enum_Code.Request,
             identifier: 'int' = 0,
             total_length: 'Optional[int]' = None,
             type: 'Optional[Enum_MethodType | int]' = Enum_MethodType.Identity,  # pylint: disable=redefined-builtin
             data: 'Data_TypeData | Mapping[str, Any] | bytes' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_EAP':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            code: Code.
            identifier: Identifier.
            total_length: Length field, the header included; the length of the
                packet when :data:`None`, which it has to be when given, but in
                a rebuild of a cut packet, or of one whose Length is below its
                header and which carries no data.
            type: Type of a Request or a Response; :data:`None` for a packet
                with no Type field, as any other is.
            data: Type-Data of a Request or a Response, as its octets, its data
                model or a mapping of the model's fields; the Data of any other
                packet, as its octets.
            trailer: Octets after the packet, outside the Length field;
                written as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``code`` or ``type`` is a name, or a value its
                field cannot carry; if ``type`` is given for a packet other than
                a Request or a Response; if ``data`` is not :class:`bytes` for a
                packet with no Type, or is given, for a Request or a Response
                with none, since it would read back as the Type; if a field of
                ``data`` does not fit; or if ``total_length`` is not the length
                of the packet.
            UnexpectedKeyword: If ``data`` holds a field its constructor never
                reads (:issue:`3572`), as an Expanded Nak's an Expanded Type's
                (:issue:`3883`).

        Note:
            A Request or a Response with no Type, a Success or a Failure with
            data, a Nak in a Request and a Type-Data breaking its Type's format
            are not checked here but by :meth:`read`, so :meth:`from_fields`
            and a call of the class refuse them, while a direct call of this
            method or of :meth:`pack`, which reads nothing back, makes them.

        .. versionchanged:: 1.12.1

           An Expanded Nak given a field of an Expanded Type is refused
           (:issue:`3883`).

        """
        code_ = self._make_index(code, Enum_Code, bits=8, name='code')
        identifier = self._make_uint(identifier, bits=8, name='identifier')

        typed = code_ in (Enum_Code.Request, Enum_Code.Response)
        type_ = None  # type: Optional[Enum_MethodType]
        if type is not None:
            if not typed:
                raise ProtocolError(f'{self.alias}: {code_!r} carries no Type')
            type_ = self._make_index(type, Enum_MethodType, bits=8, name='type')

        if isinstance(data, (bytes, bytearray)):
            octets = bytes(data)
        elif type_ is None or not isinstance(data, Mapping):
            raise ProtocolError(f'{self.alias}: invalid data: must be the octets of a packet with no '
                                f'Type, or the Type-Data of one with, not {data!r}')
        else:
            _, constructor = self._lookup_type(type_)
            with self._read_fields(data, constructor, name=f'[Type {type_}]') as fields:
                octets = constructor(type_, fields)
        # NOTE: A Request or a Response reads its Type from the first octet past the Length
        # field, so data with no Type would read back as one.
        if typed and type_ is None and octets:
            raise ProtocolError(f'{self.alias}: data given with no Type')

        size = (4 if type_ is None else 5) + len(octets)
        if total_length is None:
            total_length = size
        total_length = self._make_uint(total_length, bits=16, name='length')
        # NOTE: Another Length would read back with octets moved between the data and the
        # trailer, unless it is below an empty header's, or a rebuild of a cut packet carries it.
        if (total_length != size and not (size == 4 and total_length < 4)
                and cut_at(self) is None):
            raise ProtocolError(f'{self.alias}: length {total_length} is not the {size} octet(s) '
                                'of the packet')

        return Schema_EAP(
            code=code_,
            identifier=identifier,
            length=total_length,
            type=type_,
            data=octets,
            payload=b'',
            trailer=trailer,
        )

    @classmethod
    def register_type(cls, code: 'Enum_MethodType', meth: 'str | tuple[TypeParser, TypeConstructor]') -> 'None':
        """Register a Type-Data parser.

        Args:
            code: EAP method type.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct its Type-Data; see
                :attr:`__type__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op, so an override
                can be undone.

        """
        incumbent = cls.__type__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'EAP method type {code} already registered, overwriting', RegistryWarning)
        cls.__type__[code] = meth

    @classmethod
    def index_member(cls) -> 'Enum_PacketType':
        """Registry member of the protocol.

        Returns:
            The EAPOL Packet Type carrying an EAP packet, as none of the
            link-layer, EtherType, transport or port registries names EAP.

        """
        return Enum_PacketType.EAPOL_EAP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object."""
        return 4

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_EAP') -> 'dict[str, Any]':  # type: ignore[override]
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
            'code': data.code,
            'identifier': data.identifier,
            # NOTE: As ``total_length``: ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.get('length'),
            'type': data.type,
            'data': data.data,
            'trailer': data.get('trailer', b''),
        }

    def _check_type_data(self, code: 'Enum_Code', type: 'Enum_MethodType', data: 'bytes') -> 'None':  # pylint: disable=redefined-builtin
        """Check a Type-Data against the format :rfc:`3748#section-5` gives its Type.

        Args:
            code: Code of the packet.
            type: EAP method type
            data: Type-Data

        Warns:
            ProtocolWarning: On a parse or a rebuild, as
                :func:`~pcapkit.utilities.conformance.nonconforming` warns, at
                the first of these the Type-Data breaks:

                * a Legacy Nak's desiring no Type, or one of the Types 1 to 3,
                  which are no authentication Types (:rfc:`3748#section-5.3.1`),
                  and an Expanded Nak's desiring no Type, or such an IETF Type
                  (:rfc:`3748#section-5.3.2`);
                * those of :data:`~pcapkit.protocols.link.eap.const.TEXT_RULES`,
                  a Notification Response's carrying data, a Notification or a GTC
                  Request's carrying no message (:rfc:`3748#section-5.2`,
                  :rfc:`3748#section-5.6`), one ending in a null where its Type
                  forbids it (:rfc:`3748#section-5.1`, :rfc:`3748#section-5.2`,
                  :rfc:`3748#section-5.5`, :rfc:`3748#section-5.6`), and a
                  displayable message not UTF-8 (:rfc:`3748#section-1.2`).

                Under :envvar:`PCAPKIT_MIMIC` ``'wireshark'``, an Identity that
                breaks none of these and is not printable ASCII warns too, as
                :func:`~pcapkit.utilities.conformance.anomalous` warns, unless
                it is the Encrypted IMSI identity Wireshark takes in place of
                the flag.

        """
        name = f'{self.alias}: [Type {type}]'
        if type == Enum_MethodType.Legacy_Nak:
            if not data or any(0 < octet < 4 for octet in data):
                report(f'{name} invalid desired types: {data!r}', verdict=engine_verdict(_MIMIC_RULES, 'eap'))
            return
        if type == Enum_MethodType.Reserved_for_the_Expanded_Type:
            body = data[7:]
            # NOTE: Entries not 8 octets each are no Expanded Types, which the reader keeps
            # raw, so only whole ones are checked.
            if data[:7] == EXPANDED_NAK and (not body or (not len(body) % 8 and any(
                    body[index + 1:index + 4] == b'\x00\x00\x00'
                    and 0 < int.from_bytes(body[index + 4:index + 8], 'big') < 4
                    for index in range(0, len(body), 8)))):
                report(f'{name} invalid Expanded Nak types: {body!r}', verdict=engine_verdict(_MIMIC_RULES, 'eap'))
            return

        rules = TEXT_RULES.get((type, code), frozenset())
        message = data.split(b'\x00', 1)[0] if 'prefix' in rules else data
        try:
            message.decode('utf-8')
        except UnicodeDecodeError:
            utf8 = False
        else:
            utf8 = True

        if 'empty' in rules and data:
            problem = f'data in a Response: {data!r}'  # type: Optional[str]
        elif 'nonempty' in rules and not data:
            problem = 'no message'
        elif 'unterminated' in rules and data.endswith(b'\x00'):
            problem = f'null-terminated text: {data!r}'
        elif rules & {'message', 'prefix'} and not utf8:
            problem = f'message not UTF-8: {message!r}'
        else:
            problem = None

        # NOTE: Wireshark flags an Identity holding any octet that is not printable ASCII,
        # a null or one not UTF-8 among them, and reads on.
        identity = type == Enum_MethodType.Identity
        if problem is not None:
            report(f'{name} {problem}', verdict=engine_verdict(_MIMIC_RULES, 'text', identity))
        elif identity:
            report(f'{name} identity not printable ASCII: {data!r}', refused=None,
                   verdict=engine_verdict(_MIMIC_RULES, 'identity', data))

    def _lookup_type(self, type: 'Enum_MethodType') -> 'tuple[TypeParser, TypeConstructor]':  # pylint: disable=redefined-builtin
        """Look up the parser and constructor of a Type's Type-Data.

        Args:
            type: EAP method type

        Returns:
            What :attr:`__type__` holds for ``type``, as callables.

        Raises:
            ProtocolError: If :attr:`__type__` names a method the class does not
                have.

        """
        name = self._lookup_registry(self.__type__, type)
        if not isinstance(name, str):
            return name[0], name[1]
        parser = getattr(self, f'_read_type_{name}', None)
        constructor = getattr(self, f'_make_type_{name}', None)
        if parser is None or constructor is None:
            raise ProtocolError(f'{self.alias}: no Type-Data methods named {name!r}')
        return parser, constructor

    def _read_type_unknown(self, type: 'Enum_MethodType', data: 'bytes') -> 'bytes':  # pylint: disable=redefined-builtin,unused-argument
        """Read a Type-Data with no decoder registered: its raw octets.

        Args:
            type: EAP method type
            data: Type-Data

        Returns:
            ``data`` itself.

        """
        return data

    def _read_type_text(self, type: 'Enum_MethodType', data: 'bytes') -> 'Data_Text':  # pylint: disable=redefined-builtin
        """Read the displayable text of the Identity, Notification, OTP and GTC Types.

        Args:
            type: EAP method type
            data: Type-Data

        Returns:
            Parsed Type-Data.

        Raises:
            ProtocolError: If ``data`` is not UTF-8, as :rfc:`3748#section-5`
                encodes it.

        """
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ProtocolError(f'{self.alias}: [Type {type}] invalid text: {data!r}') from exc
        return Data_Text(text=text)

    def _read_type_nak(self, type: 'Enum_MethodType', data: 'bytes') -> 'Data_Nak':  # pylint: disable=redefined-builtin,unused-argument
        """Read the Legacy Nak Type (:rfc:`3748#section-5.3.1`).

        Args:
            type: EAP method type
            data: Type-Data

        Returns:
            Parsed Type-Data, one Type per octet; :meth:`_check_type_data`
            checks them.

        """
        return Data_Nak(types=tuple(Enum_MethodType.get(octet) for octet in data))

    def _read_type_md5_challenge(self, type: 'Enum_MethodType', data: 'bytes') -> 'Data_MD5Challenge':  # pylint: disable=redefined-builtin
        """Read the MD5-Challenge Type (:rfc:`3748#section-5.4`).

        Args:
            type: EAP method type
            data: Type-Data

        Returns:
            Parsed Type-Data.

        Raises:
            ProtocolError: If ``data`` is empty, or its Value-Size runs past it.

        """
        if not data or 1 + data[0] > len(data):
            raise ProtocolError(f'{self.alias}: [Type {type}] invalid value size')
        size = data[0]
        return Data_MD5Challenge(
            value_size=size,
            value=data[1:1 + size],
            name=data[1 + size:],
        )

    def _read_type_expanded(self, type: 'Enum_MethodType',  # pylint: disable=redefined-builtin
                            data: 'bytes') -> 'Data_Expanded | Data_ExpandedNak':
        """Read the Expanded Type (:rfc:`3748#section-5.7`).

        Args:
            type: EAP method type
            data: Type-Data

        Returns:
            Parsed Type-Data; an Expanded Nak's where the Vendor-Id is zero and
            the Vendor-Type 3 (:rfc:`3748#section-5.3.2`), whose Types
            :meth:`_check_type_data` checks.

        Raises:
            ProtocolError: If ``data`` is short of the Vendor-Id and the
                Vendor-Type; or if an Expanded Nak's data holds other than whole
                Types of the Expanded Type.

        """
        if len(data) < 7:
            raise ProtocolError(f'{self.alias}: [Type {type}] no Vendor-Id and Vendor-Type')
        vendor_id, vendor_type = self._read_expanded_type(data[:7])
        if data[:7] != EXPANDED_NAK:
            return Data_Expanded(vendor_id=vendor_id, vendor_type=vendor_type, vendor_data=data[7:])

        body = data[7:]
        if len(body) % 8 or any(body[index] != 254 for index in range(0, len(body), 8)):
            raise ProtocolError(f'{self.alias}: [Type {type}] invalid Expanded Nak')
        types = []  # type: list[Data_ExpandedType]
        for index in range(0, len(body), 8):
            vendor_id, vendor_type = self._read_expanded_type(body[index + 1:index + 8])
            types.append(Data_ExpandedType(vendor_id=vendor_id, vendor_type=vendor_type))
        return Data_ExpandedNak(types=tuple(types))

    def _make_type_unknown(self, type: 'Enum_MethodType',  # pylint: disable=redefined-builtin
                           data: 'Mapping[str, Any]') -> 'bytes':
        """Make a Type-Data with no constructor registered.

        Args:
            type: EAP method type
            data: Type-Data fields; none can be written.

        Returns:
            Empty Type-Data, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: no constructor for Type {type!r}; give its octets')
        return b''

    def _make_type_text(self, type: 'Enum_MethodType',  # pylint: disable=redefined-builtin
                        data: 'Data_Text | Mapping[str, Any]') -> 'bytes':
        """Make the displayable text of the Identity, Notification, OTP and GTC Types.

        Args:
            type: EAP method type
            data: Type-Data fields, i.e. ``text``.

        Returns:
            Type-Data.

        Raises:
            ProtocolError: If ``text`` is not a :obj:`str`.

        """
        text = data.get('text', '')
        if not isinstance(text, str):
            raise ProtocolError(f'{self.alias}: [Type {type}] invalid text: {text!r}')
        return text.encode('utf-8')

    def _make_type_nak(self, type: 'Enum_MethodType',  # pylint: disable=redefined-builtin
                       data: 'Data_Nak | Mapping[str, Any]') -> 'bytes':
        """Make the Legacy Nak Type.

        Args:
            type: EAP method type
            data: Type-Data fields, i.e. ``types``.

        Returns:
            Type-Data.

        Raises:
            ProtocolError: If a Type does not fit in an octet.

        """
        types = tuple(data.get('types', ()))
        return bytes(int(self._make_index(item, Enum_MethodType, bits=8, name=f'[Type {type}] type'))
                     for item in types)

    def _make_type_md5_challenge(self, type: 'Enum_MethodType',  # pylint: disable=redefined-builtin
                                 data: 'Data_MD5Challenge | Mapping[str, Any]') -> 'bytes':
        """Make the MD5-Challenge Type.

        Args:
            type: EAP method type
            data: Type-Data fields, i.e. ``value``, ``name`` and optionally
                ``value_size``, by default that of the value.

        Returns:
            Type-Data.

        Raises:
            ProtocolError: If ``value`` or ``name`` is not :class:`bytes`, or
                ``value_size`` is not the length of ``value``.

        """
        value, name = data.get('value', b''), data.get('name', b'')
        if not isinstance(value, (bytes, bytearray)) or not isinstance(name, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [Type {type}] invalid value or name: {value!r}, {name!r}')
        size = data.get('value_size')
        size = self._make_uint(len(value) if size is None else size, bits=8, name=f'[Type {type}] value size')
        # NOTE: Another Value-Size would read back with octets moved between the value and the name.
        if size != len(value):
            raise ProtocolError(f'{self.alias}: [Type {type}] value size {size} is not its value\'s {len(value)}')
        return bytes((size,)) + bytes(value) + bytes(name)

    @_layout(lambda data: Data_ExpandedNak if data.get('types') is not None else Data_Expanded)
    def _make_type_expanded(self, type: 'Enum_MethodType',  # pylint: disable=redefined-builtin
                            data: 'Data_Expanded | Data_ExpandedNak | Mapping[str, Any]') -> 'bytes':
        """Make the Expanded Type.

        Args:
            type: EAP method type
            data: Type-Data fields, i.e. ``vendor_id``, ``vendor_type`` and
                ``vendor_data``; or an Expanded Nak's ``types``, each its
                ``vendor_id`` and ``vendor_type``.

        Returns:
            Type-Data.

        Raises:
            ProtocolError: If a Vendor-Id or a Vendor-Type does not fit, or
                ``vendor_data`` is not :class:`bytes`; or if the Vendor-Id is
                zero and the Vendor-Type 3, which is the Expanded Nak's.

        """
        types = data.get('types')
        if types is not None:
            out = bytearray(EXPANDED_NAK)
            for item in types:
                if not isinstance(item, Mapping):
                    raise ProtocolError(f'{self.alias}: [Type {type}] invalid Expanded Nak type: {item!r}')
                out.append(254)
                out += self._make_expanded_type(type, item.get('vendor_id', 0), item.get('vendor_type', 0))
            return bytes(out)

        vendor_data = data.get('vendor_data', b'')
        if not isinstance(vendor_data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [Type {type}] invalid vendor data: {vendor_data!r}')
        head = self._make_expanded_type(type, data.get('vendor_id', 0), data.get('vendor_type', 0))
        if head == EXPANDED_NAK:
            raise ProtocolError(f'{self.alias}: [Type {type}] Vendor-Type 3 of the IETF is the '
                                'Expanded Nak; give its types')
        return head + bytes(vendor_data)

    def _read_expanded_type(self, data: 'bytes') -> 'tuple[int, Enum_MethodType | int]':
        """Read a Vendor-Id and a Vendor-Type.

        Args:
            data: The seven octets of the two.

        Returns:
            The Vendor-Id, and the Vendor-Type, an IETF Method Type where the
            Vendor-Id is zero (:rfc:`3748#section-5.7`).

        """
        vendor_id = int.from_bytes(data[:3], 'big')
        vendor_type = int.from_bytes(data[3:7], 'big')  # type: Enum_MethodType | int
        if not vendor_id:
            vendor_type = Enum_MethodType.get(vendor_type)
        return vendor_id, vendor_type

    def _make_expanded_type(self, type: 'Enum_MethodType', vendor_id: 'int',  # pylint: disable=redefined-builtin
                            vendor_type: 'Enum_MethodType | int') -> 'bytes':
        """Make a Vendor-Id and a Vendor-Type.

        Args:
            type: EAP method type
            vendor_id: Vendor-Id.
            vendor_type: Vendor-Type, an IETF Method Type where the Vendor-Id
                is zero.

        Returns:
            The seven octets of the two.

        """
        vendor_id = self._make_uint(vendor_id, bits=24, name=f'[Type {type}] vendor ID')
        if not vendor_id:
            vendor_type = self._make_index(vendor_type, Enum_MethodType, bits=32, name=f'[Type {type}] vendor type')
        else:
            vendor_type = self._make_uint(vendor_type, bits=32, name=f'[Type {type}] vendor type')
        return self._make_pack(vendor_id, size=3) + self._make_pack(int(vendor_type), size=4)
