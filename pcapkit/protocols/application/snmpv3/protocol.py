# -*- coding: utf-8 -*-
"""SNMPv3 - Simple Network Management Protocol version 3
===========================================================

.. module:: pcapkit.protocols.application.snmpv3.protocol

:mod:`pcapkit.protocols.application.snmpv3.protocol` holds
:class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`, the extractor for
the messages of :rfc:`3412`, which carry the PDUs of :rfc:`3416` over the transport
mappings of :rfc:`3417`, with the User-based Security Model of :rfc:`3414`. A
message is a BER-encoded ``SNMPv3Message`` (:rfc:`3412#section-6`), read as below:

.. list-table::
   :header-rows: 1

   * - Name
     - Description
   * - ``snmp.version``
     - msgVersion, ``3``
   * - ``snmp.msg_id``
     - msgID
   * - ``snmp.max_size``
     - msgMaxSize
   * - ``snmp.flags``
     - msgFlags, a :class:`~pcapkit.protocols.application.snmpv3.data.Flags`
   * - ``snmp.security_model``
     - msgSecurityModel
   * - ``snmp.security_parameters``
     - msgSecurityParameters: a
       :class:`~pcapkit.protocols.application.snmpv3.data.USM` where msgSecurityModel
       is ``3``, the User-based Security Model, or else the octets
   * - ``snmp.scoped_pdu``
     - msgData: a :class:`~pcapkit.protocols.application.snmpv3.data.ScopedPDU`, or
       the octets of an ``encryptedPDU``
   * - ``snmp.raw``
     - the message as captured, where its BER encoding is not the one
       :meth:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3.make` writes

It is decoded with the ASN.1 modules :mod:`pcapkit.protocols.application.snmp.asn1`
holds, compiled from those RFCs by |pycrate|_'s ``pycrate_asn1c``, with the BER codec
SNMPv1 uses. The ``data`` that :rfc:`3412#section-6` types ``ANY`` is decoded as the
``PDUs`` of :rfc:`3416`, as :rfc:`3412#section-6.8.3` gives it. An encryptedPDU is
kept as its octets, as no key is known to decrypt it.

.. versionadded:: 1.12.0

"""
import collections.abc
import copy
import threading
from typing import TYPE_CHECKING

from pcapkit.const.snmpv2.pdu_type import PDUType as Enum_PDUType
from pcapkit.protocols.application.snmp.const import SNMP_INT32_MAX, SNMP_MIMIC
from pcapkit.protocols.application.snmp.protocol import SNMP, _unbounded, load_pycrate
from pcapkit.protocols.application.snmpv3.const import (SNMPV3_AUTH_FLAG, SNMPV3_CONFIRMED,
                                                        SNMPV3_FLAGS_LENGTH, SNMPV3_MAX_SIZE_MIN,
                                                        SNMPV3_MIMIC, SNMPV3_PRIV_FLAG,
                                                        SNMPV3_REPORTABLE_FLAG, SNMPV3_RESERVED_MAX,
                                                        SNMPV3_RESERVED_SHIFT, SNMPV3_USER_NAME_MAX,
                                                        SNMPV3_USM, SNMPV3_VERSION)
from pcapkit.protocols.application.snmpv3.data import USM as Data_USM
from pcapkit.protocols.application.snmpv3.data import Flags as Data_Flags
from pcapkit.protocols.application.snmpv3.data import ScopedPDU as Data_ScopedPDU
from pcapkit.protocols.application.snmpv3.data import SNMPv3 as Data_SNMPv3
from pcapkit.protocols.application.snmpv3.schema import SNMPv3 as Schema_SNMPv3
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Optional

    from typing_extensions import Literal

    from pcapkit.const.snmpv2.error_status import ErrorStatus as Enum_ErrorStatus
    from pcapkit.protocols.application.snmp.data import PDU as Data_PDU
    from pcapkit.protocols.application.snmp.data import BulkPDU as Data_BulkPDU

__all__ = ['SNMPv3']

#: The private copies of the vendored ``SNMPv3Message`` and
#: ``UsmSecurityParameters`` that :meth:`SNMPv3.read` and :meth:`SNMPv3.make` share;
#: see :func:`_message`. :data:`None` until they are built.
_MESSAGE = None  # type: Any

#: Guards :data:`_MESSAGE`, which is stateful, as SNMPv1's ``_MESSAGE_LOCK`` does.
_MESSAGE_LOCK = threading.Lock()


def _message(module: 'Any') -> 'tuple[Any, Any]':
    """The private copies, built on first use; call it holding :data:`_MESSAGE_LOCK`.

    The ``data`` of the message's ``ScopedPDU`` is ``PDUs``, and no bound of either
    is checked, so that a value past its range is read for :meth:`SNMPv3.read` to
    report.

    Args:
        module: :mod:`pcapkit.protocols.application.snmp.asn1._snmp`.

    Returns:
        The ``SNMPv3Message`` and ``UsmSecurityParameters`` copies.

    """
    global _MESSAGE  # pylint: disable=global-statement

    if _MESSAGE is None:
        message = copy.deepcopy(module.SNMPv3MessageSyntax.SNMPv3Message)
        pdus = copy.deepcopy(module.SNMPv2_PDU.PDUs)
        pdus._name = 'data'  # pylint: disable=protected-access
        scoped = message._cont['msgData']._cont['plaintext']  # pylint: disable=protected-access
        scoped._cont['data'] = pdus  # pylint: disable=protected-access
        usm = copy.deepcopy(module.USMSecurityParametersSyntax.UsmSecurityParameters)
        _MESSAGE = (_unbounded(message), _unbounded(usm))
    return _MESSAGE


class SNMPv3(SNMP[Data_SNMPv3, Schema_SNMPv3],
             schema=Schema_SNMPv3, data=Data_SNMPv3):
    """This class implements the SNMP version 3 messages of :rfc:`3412`.

    A message is refused, and behind UDP kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, where it is not one:

    * where |pycrate|_ is not installed;
    * where it is not a well-formed ``SNMPv3Message``: cut short, or carrying a PDU
      type :rfc:`3416#section-3` does not define;
    * where its msgSecurityModel is ``3`` and its msgSecurityParameters are not a
      well-formed ``UsmSecurityParameters``, which :rfc:`3414#section-3.2` discards;
    * where octets follow either, as a datagram holds one message
      (:rfc:`3417#section-3.1`);
    * where a ``SEQUENCE`` holds more components than :rfc:`3412`, :rfc:`3414` or
      :rfc:`3416` gives it, which |pycrate|_ reads past;
    * where its msgVersion is not ``3`` (:rfc:`3412#section-6.1`).

    It is read past, with a :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, and a
    construction is refused, where it breaks a format or value rule
    (:issue:`3234`):

    * the PDU's rules, as :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`
      lists them, the encoding rules of :rfc:`3417#section-8` over the whole
      message and its ``UsmSecurityParameters`` among them;
    * a msgID outside ``0..2147483647``, a msgMaxSize outside ``484..2147483647``,
      or a msgSecurityModel outside ``1..2147483647`` (:rfc:`3412#section-6`);
    * a msgFlags of other than one octet (:rfc:`3412#section-6`), whose flags are
      then read from its first octet, or none;
    * a reserved bit of msgFlags set, a privFlag without the authFlag, or a
      reportableFlag of zero for a PDU of the Confirmed Class or of one for any
      other (:rfc:`3412#section-6.4`);
    * a plaintext ``ScopedPDU`` with the privFlag set, or an encryptedPDU without it
      (:rfc:`3412#section-6.7`);
    * a msgAuthoritativeEngineBoots or msgAuthoritativeEngineTime outside
      ``0..2147483647``, or a msgUserName past 32 octets (:rfc:`3414#section-2.4`).

    Scapy has no SNMPv3 dissector, so with :data:`~pcapkit.utilities.config.MIMIC`
    at ``'scapy'`` every rule is as unset; at ``'wireshark'``, the msgFlags rules
    but its size, and the ``ScopedPDU`` rule, are read and built silently, the
    PDU's as for SNMPv2c, and an empty msgUserName, which :rfc:`3414#section-2.4`
    allows, warns; see the :ref:`Mimic Mode table <mimic-mode-snmpv3>`.

    A message whose BER encoding is not the one :meth:`make` writes, its
    ``UsmSecurityParameters`` and msgFlags among it, keeps its octets as ``raw``,
    which :meth:`make` writes back, so that it rebuilds byte for byte.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Simple Network Management Protocol version 3"]':
        """Name of current protocol."""
        return 'Simple Network Management Protocol version 3'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the octets of its message."""
        return len(self.__header__.data)

    @property
    def type(self) -> 'Optional[Enum_PDUType]':
        """PDU type, :obj:`None` where the ``ScopedPDU`` is encrypted."""
        scoped = self._info.scoped_pdu
        return None if isinstance(scoped, bytes) else scoped.pdu.type

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["SNMPv3"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's canonical name, as
            :rfc:`3584#section-1.3` names it.

        """
        return ('SNMPv3',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_SNMPv3':  # pylint: disable=unused-argument
        """Read SNMP version 3.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is not one, as the class lists; or, on a
                construction, if it breaks a format or value rule.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule, once
                per offending field and once per encoding rule, unless
                :data:`~pcapkit.utilities.config.MIMIC` accepts it.
            MissingExtraWarning: If |pycrate|_ is not installed, the first time the
                ``asn1`` extra is needed.

        """
        if length is None:
            length = len(self)
        data = self.__header__.data

        _, codec, charpy, module = load_pycrate('decoding')
        usm = None  # type: Optional[tuple[Data_USM, list[Any], bool]]
        pdu = None  # type: Optional[Data_PDU | Data_BulkPDU]
        with _MESSAGE_LOCK:
            spec, usm_spec = _message(module)
            try:
                char = charpy(data)
                spec.from_ber(char)
                trailing = char.len_byte()
                value = spec.get_val()
                canonical = spec.to_ber() == data
                tlv = codec.decode_all(charpy(data))[0]
                header = value['msgGlobalData']
                kind, scoped = value['msgData']
                # NOTE: Converted under the lock, as ``get_val()`` hands back the decoder's
                # own containers; the PDU's type is its tag, as pycrate names its alternative.
                if kind == 'plaintext':
                    pdu = self._read_pdu(scoped['data'], tlv[4][3][4][2][2])
                    scoped_pdu = Data_ScopedPDU(
                        context_engine_id=scoped['contextEngineID'], context_name=scoped['contextName'],
                        pdu=pdu)  # type: Data_ScopedPDU | bytes
                else:
                    scoped_pdu = bytes(scoped)
            except Exception as error:
                # NOTE: ``Exception``, as pycrate raises from its own hierarchies (``ASN1Err``,
                # ``CharpyErr``) or ``IndexError`` where the octets end first.
                raise ProtocolError(f'SNMPv3: malformed message: {error}') from error
            params = value['msgSecurityParameters']
            if header['msgSecurityModel'] == SNMPV3_USM:
                usm = self._read_usm(usm_spec, codec, charpy, params)
        if trailing:
            raise ProtocolError(f'SNMPv3: {trailing} octet(s) after the message')
        leaves, first = self._read_layout(tlv, kind == 'plaintext')
        if value['msgVersion'] != SNMPV3_VERSION:
            raise ProtocolError(f'SNMPv3: invalid version: {value["msgVersion"]}')

        tlvs, simple = [tlv], leaves
        if usm is not None:
            tlvs.append(usm[1])
            simple = leaves + self._read_components(usm[1], 6, 'UsmSecurityParameters')
            canonical = canonical and usm[2]
        self._check_encoding(tlvs, simple)
        octets = header['msgFlags']
        flags = self._read_flags(octets)
        self._check_header(header, flags, scoped_pdu)
        if usm is not None:
            self._check_usm(usm[0])
        if pdu is not None:
            # NOTE: Each simple type's content octets, for the mimic sites that turn on them;
            # empty where constructed, a form pycrate refuses for an INTEGER.
            contents = [b'' if leaf[1] else data[leaf[4][0] // 8:leaf[4][1] // 8] for leaf in leaves[first:]]
            self._check_pdu(pdu, contents)
        snmp = Data_SNMPv3(
            version=value['msgVersion'],
            msg_id=header['msgID'],
            max_size=header['msgMaxSize'],
            flags=flags,
            security_model=header['msgSecurityModel'],
            security_parameters=params if usm is None else usm[0],
            scoped_pdu=scoped_pdu,
        )
        if not canonical or len(octets) != SNMPV3_FLAGS_LENGTH:
            snmp.__update__([('raw', data)])
        return snmp

    def make(self, *,
             version: 'int' = SNMPV3_VERSION,
             msg_id: 'int' = 0,
             max_size: 'int' = SNMPV3_MAX_SIZE_MIN,
             auth: 'bool' = False,
             priv: 'bool' = False,
             reportable: 'Optional[bool]' = None,
             reserved: 'int' = 0,
             security_model: 'int' = SNMPV3_USM,
             security_parameters: 'Optional[Data_USM | collections.abc.Mapping[str, Any] | bytes]' = None,
             encrypted_pdu: 'Optional[bytes]' = None,
             context_engine_id: 'bytes | str' = b'',
             context_name: 'bytes | str' = b'',
             type: 'Optional[Enum_PDUType | int]' = None,  # pylint: disable=redefined-builtin
             request_id: 'Optional[int]' = None,
             error_status: 'Optional[Enum_ErrorStatus | int]' = None,
             error_index: 'Optional[int]' = None,
             non_repeaters: 'Optional[int]' = None,
             max_repetitions: 'Optional[int]' = None,
             variable_bindings: 'Iterable[Any]' = (),
             raw: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> 'Schema_SNMPv3':
        """Make (construct) packet data.

        A plaintext ``ScopedPDU`` is made from ``context_engine_id``,
        ``context_name`` and its PDU, which ``type`` names, with the keywords of its
        data model, every other refused, as for
        :meth:`SNMPv2c.make <pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c.make>`;
        an encryptedPDU from ``encrypted_pdu``, which no PDU keyword comes with. The
        octets are then read back, so that a construction holds to the rules the
        class lists.

        Args:
            version: msgVersion, which must be ``3``.
            msg_id: msgID.
            max_size: msgMaxSize.
            auth: msgFlags' authFlag.
            priv: msgFlags' privFlag.
            reportable: msgFlags' reportableFlag; :obj:`None` for that of the PDU's
                class, and zero for an encryptedPDU.
            reserved: msgFlags' reserved bits, ``0`` to ``31``.
            security_model: msgSecurityModel.
            security_parameters: msgSecurityParameters, :class:`bytes` written as
                its octets, or a :class:`~pcapkit.protocols.application.snmpv3.data.USM`
                or a mapping of its keys, encoded as ``UsmSecurityParameters``;
                :obj:`None` for one of empty strings and zeros where
                ``security_model`` is ``3``, and for no octets otherwise.
            encrypted_pdu: The octets of an encryptedPDU.
            context_engine_id: contextEngineID, a :obj:`str` encoded as UTF-8.
            context_name: contextName, a :obj:`str` encoded as UTF-8.
            type: PDU type.
            request_id: request-id; :obj:`None` for 0.
            error_status: error-status; :obj:`None` for 0.
            error_index: error-index; :obj:`None` for 0.
            non_repeaters: non-repeaters; :obj:`None` for 0.
            max_repetitions: max-repetitions; :obj:`None` for 0.
            variable_bindings: variable-bindings, as for SNMPv2c.
            raw: The message's octets, written verbatim in place of the encoding of
                every other argument, as :meth:`read` keeps them.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not ``3``; if a value does not fit its
                field; if ``encrypted_pdu`` comes with a PDU keyword, or neither it
                nor ``type`` is given; if ``type`` names no PDU of :rfc:`3416`; or
                if |pycrate|_ is not installed. On a construction, :meth:`read`
                then refuses those breaking a format or value rule.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time the
                ``asn1`` extra is needed.

        """
        version_ = self._make_version(version)
        if raw is not None:
            return Schema_SNMPv3(data=bytes(raw))

        given = {
            'request_id': request_id, 'error_status': error_status, 'error_index': error_index,
            'non_repeaters': non_repeaters, 'max_repetitions': max_repetitions,
        }
        encrypted = None  # type: Optional[bytes]
        if encrypted_pdu is not None:
            if type is not None or any(value is not None for value in given.values()) or variable_bindings:
                raise ProtocolError('SNMPv3: a PDU keyword given with encrypted_pdu')
            encrypted = self._make_string(encrypted_pdu, 'encryptedPDU')
        elif type is None:
            raise ProtocolError('SNMPv3: no PDU type; pass type, or encrypted_pdu')
        header = {
            'msgID': self._make_integer(msg_id, 'msgID'),
            'msgMaxSize': self._make_integer(max_size, 'msgMaxSize'),
            'msgSecurityModel': self._make_integer(security_model, 'msgSecurityModel'),
        }  # type: dict[str, Any]
        reserved_ = self._make_integer(reserved, 'reserved')
        if not 0 <= reserved_ <= SNMPV3_RESERVED_MAX:
            raise ProtocolError(f'SNMPv3: invalid reserved: {reserved!r}')

        _, _, _, module = load_pycrate('encoding')
        with _MESSAGE_LOCK:
            spec, usm_spec = _message(module)
            if encrypted is None:
                pdus = spec._cont['msgData']._cont['plaintext']._cont['data']  # pylint: disable=protected-access
                choice = self._make_pdu(pdus, type, given, variable_bindings)
                scoped = ('plaintext', {
                    'contextEngineID': self._make_string(context_engine_id, 'contextEngineID'),
                    'contextName': self._make_string(context_name, 'contextName'),
                    'data': choice,
                })  # type: tuple[str, Any]
                if reportable is None:
                    reportable = int(self._make_enum(type, Enum_PDUType, 'PDU type')) in SNMPV3_CONFIRMED
            else:
                scoped = ('encryptedPDU', encrypted)
            header['msgFlags'] = bytes((
                (SNMPV3_AUTH_FLAG if self._make_flag(auth, 'auth') else 0)
                | (SNMPV3_PRIV_FLAG if self._make_flag(priv, 'priv') else 0)
                | (SNMPV3_REPORTABLE_FLAG if reportable is not None
                   and self._make_flag(reportable, 'reportable') else 0)
                | reserved_ << SNMPV3_RESERVED_SHIFT,
            ))
            params = self._make_parameters(usm_spec, header['msgSecurityModel'], security_parameters)
            try:
                spec.set_val({
                    'msgVersion': version_,
                    'msgGlobalData': header,
                    'msgSecurityParameters': params,
                    'msgData': scoped,
                })
                encoded = spec.to_ber()
            except Exception as error:
                # NOTE: As in ``read``, pycrate's encoder raises from its own hierarchies.
                raise ProtocolError(f'SNMPv3: cannot encode message: {error}') from error
        return Schema_SNMPv3(data=encoded)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_SNMPv3') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: the message's fields, its
            msgFlags', its ``ScopedPDU``'s and its PDU's, and ``raw`` where the
            message holds it.

        """
        flags = data['flags']
        fields = {
            'version': data['version'],
            'msg_id': data['msg_id'],
            'max_size': data['max_size'],
            'auth': flags['auth'],
            'priv': flags['priv'],
            'reportable': flags['reportable'],
            'reserved': flags['reserved'],
            'security_model': data['security_model'],
            'security_parameters': data['security_parameters'],
            'raw': data.get('raw'),
        }  # type: dict[str, Any]
        scoped = data['scoped_pdu']
        if isinstance(scoped, bytes):
            fields['encrypted_pdu'] = scoped
        else:
            fields['context_engine_id'] = scoped['context_engine_id']
            fields['context_name'] = scoped['context_name']
            for name in scoped['pdu']:
                fields[name] = scoped['pdu'][name]
        return fields

    def _read_usm(self, spec: 'Any', codec: 'Any', charpy: 'Any',
                  octets: 'bytes') -> 'tuple[Data_USM, list[Any], bool]':
        """Read the ``UsmSecurityParameters`` msgSecurityParameters holds
        (:rfc:`3414#section-2.4`); call it holding :data:`_MESSAGE_LOCK`.

        Args:
            spec: The private ``UsmSecurityParameters`` copy.
            codec: ``ASN1CodecBER``.
            charpy: ``Charpy``.
            octets: msgSecurityParameters.

        Returns:
            Its data model, its TLV, and whether its encoding is the one
            :meth:`make` writes.

        Raises:
            ProtocolError: If they are not a well-formed ``UsmSecurityParameters``,
                or octets follow it.

        """
        try:
            char = charpy(octets)
            spec.from_ber(char)
            trailing = char.len_byte()
            value = spec.get_val()
            canonical = spec.to_ber() == octets
            tlv = codec.decode_all(charpy(octets))[0]
        except Exception as error:
            # NOTE: As in ``read``, pycrate raises from its own hierarchies.
            raise ProtocolError(f'SNMPv3: malformed UsmSecurityParameters: {error}') from error
        if trailing:
            raise ProtocolError(f'SNMPv3: {trailing} octet(s) after the UsmSecurityParameters')
        usm = Data_USM(
            engine_id=value['msgAuthoritativeEngineID'],
            engine_boots=value['msgAuthoritativeEngineBoots'],
            engine_time=value['msgAuthoritativeEngineTime'],
            user_name=value['msgUserName'],
            authentication_parameters=value['msgAuthenticationParameters'],
            privacy_parameters=value['msgPrivacyParameters'],
        )
        return usm, tlv, canonical

    def _read_layout(self, message: 'list[Any]', plaintext: 'bool') -> 'tuple[list[list[Any]], int]':
        """Check that each ``SEQUENCE`` of the message holds the components
        :rfc:`3412` and :rfc:`3416` give it.

        Args:
            message: The message's TLV, as for
                :meth:`~pcapkit.protocols.application.snmp.protocol.SNMP._read_components`.
            plaintext: Whether its ``ScopedPDU`` is plaintext.

        Returns:
            The TLVs of its simple types, in order, and the index of the PDU's
            first.

        Raises:
            ProtocolError: If a ``SEQUENCE`` holds more components, which |pycrate|_
                reads one of past, or fewer.

        """
        parts = self._read_components(message, 4, 'SNMPv3Message')
        leaves = [parts[0]] + self._read_components(parts[1], 4, 'HeaderData') + [parts[2]]
        if not plaintext:
            return leaves + [parts[3]], len(leaves) + 1
        scoped = self._read_components(parts[3], 3, 'ScopedPDU')
        leaves.extend(scoped[:2])
        return leaves + self._read_pdu_layout(scoped[2]), len(leaves)

    @staticmethod
    def _read_flags(octets: 'bytes') -> 'Data_Flags':
        """Read msgFlags, from its first octet.

        Args:
            octets: Its octets.

        Returns:
            Its data model, every flag clear where it has none.

        """
        first = octets[0] if octets else 0
        return Data_Flags(
            auth=bool(first & SNMPV3_AUTH_FLAG),
            priv=bool(first & SNMPV3_PRIV_FLAG),
            reportable=bool(first & SNMPV3_REPORTABLE_FLAG),
            reserved=first >> SNMPV3_RESERVED_SHIFT,
        )

    def _check_header(self, header: 'dict[str, Any]', flags: 'Data_Flags',
                      scoped: 'Data_ScopedPDU | bytes') -> 'None':
        """Report a field of ``HeaderData`` breaking its rule (:rfc:`3412#section-6`).

        Args:
            header: ``HeaderData``, as |pycrate|_ decodes it.
            flags: Its msgFlags.
            scoped: msgData, as :meth:`read` reads it.

        """
        self._check_range(header['msgID'], 'msgID', 0, SNMP_INT32_MAX, 'bound')
        self._check_range(header['msgMaxSize'], 'msgMaxSize', SNMPV3_MAX_SIZE_MIN, SNMP_INT32_MAX, 'bound')
        size = len(header['msgFlags'])
        if size != SNMPV3_FLAGS_LENGTH:
            nonconforming(f'SNMPv3: invalid msgFlags: {size} octet(s), not {SNMPV3_FLAGS_LENGTH}',
                          mimic=self._mimic('flags_size'))
        if flags.reserved:
            nonconforming(f'SNMPv3: invalid msgFlags: reserved bits {flags.reserved:#x} set',
                          mimic=self._mimic('reserved'))
        if flags.priv and not flags.auth:
            nonconforming('SNMPv3: invalid msgFlags: the privFlag without the authFlag',
                          mimic=self._mimic('level'))
        if flags.priv == isinstance(scoped, Data_ScopedPDU):
            form = 'a plaintext ScopedPDU' if flags.priv else 'an encryptedPDU'
            state = 'set' if flags.priv else 'clear'
            nonconforming(f'SNMPv3: invalid msgData: {form} with the privFlag {state}',
                          mimic=self._mimic('privacy'))
        if isinstance(scoped, Data_ScopedPDU):
            confirmed = int(scoped.pdu.type) in SNMPV3_CONFIRMED
            if flags.reportable != confirmed:
                nonconforming(f'SNMPv3: invalid msgFlags: the reportableFlag {int(flags.reportable)} '
                              f'for a {scoped.pdu.type.name}', mimic=self._mimic('reportable'))
        self._check_range(header['msgSecurityModel'], 'msgSecurityModel', 1, SNMP_INT32_MAX, 'bound')

    def _check_usm(self, usm: 'Data_USM') -> 'None':
        """Report a field of ``UsmSecurityParameters`` breaking its rule
        (:rfc:`3414#section-2.4`).

        Args:
            usm: The ``UsmSecurityParameters``.

        """
        self._check_range(usm.engine_boots, 'msgAuthoritativeEngineBoots', 0, SNMP_INT32_MAX, 'bound')
        self._check_range(usm.engine_time, 'msgAuthoritativeEngineTime', 0, SNMP_INT32_MAX, 'bound')
        if len(usm.user_name) > SNMPV3_USER_NAME_MAX:
            nonconforming(f'SNMPv3: invalid msgUserName: {len(usm.user_name)} octets, past '
                          f'{SNMPV3_USER_NAME_MAX}', mimic=self._mimic('user_name'))
        elif not usm.user_name and config.MIMIC == 'wireshark':
            # NOTE: RFC 3414 allows it, as discovery sends it; Wireshark's SIZE(1..32) flags
            # it, which the mimic owes as a warning, never a refusal (#3359).
            anomalous('SNMPv3: msgUserName: empty, which Wireshark flags')

    def _make_flag(self, value: 'Any', name: 'str') -> 'bool':
        """Check a msgFlags bit given to :meth:`make`.

        Args:
            value: The value.
            name: Its keyword, for the error message.

        Returns:
            ``value``.

        Raises:
            ProtocolError: If ``value`` is not a :obj:`bool`.

        """
        if not isinstance(value, bool):
            raise ProtocolError(f'SNMPv3: invalid {name}: {value!r}')
        return value

    def _make_parameters(self, spec: 'Any', model: 'int', value: 'Any') -> 'bytes':
        """Make msgSecurityParameters, as :meth:`make` takes them; call it holding
        :data:`_MESSAGE_LOCK`.

        Args:
            spec: The private ``UsmSecurityParameters`` copy.
            model: msgSecurityModel.
            value: The ``security_parameters`` given to :meth:`make`.

        Returns:
            Their octets.

        Raises:
            ProtocolError: If ``value`` is none of the forms :meth:`make` takes, a
                ``UsmSecurityParameters`` is given for another Security Model, a key
                is not one of its data model's, or a value does not fit its field.

        """
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        if value is None:
            if model != SNMPV3_USM:
                return b''
            value = {}
        elif not isinstance(value, collections.abc.Mapping) or model != SNMPV3_USM:
            raise ProtocolError(f'SNMPv3: invalid msgSecurityParameters: {value!r}')
        # NOTE: Each key of the data model, with its field; strings but for the two INTEGERs.
        fields = {
            'engine_id': 'msgAuthoritativeEngineID', 'engine_boots': 'msgAuthoritativeEngineBoots',
            'engine_time': 'msgAuthoritativeEngineTime', 'user_name': 'msgUserName',
            'authentication_parameters': 'msgAuthenticationParameters',
            'privacy_parameters': 'msgPrivacyParameters',
        }
        unknown = [key for key in value if key not in fields]
        if unknown:
            raise ProtocolError(f'SNMPv3: {unknown[0]!r} is not a key of UsmSecurityParameters')
        usm = {}  # type: dict[str, Any]
        for key, field in fields.items():
            if key in ('engine_boots', 'engine_time'):
                usm[field] = self._make_integer(value.get(key, 0), field)
            else:
                usm[field] = self._make_string(value.get(key, b''), field)
        try:
            spec.set_val(usm)
            return spec.to_ber()
        except Exception as error:
            # NOTE: As in ``read``, pycrate's encoder raises from its own hierarchies.
            raise ProtocolError(f'SNMPv3: cannot encode UsmSecurityParameters: {error}') from error

    @staticmethod
    def _mimic(site: 'str') -> 'Optional[Literal["accept", "refuse"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
        value breaking the rule ``site`` names.

        Args:
            site: The rule broken, a key of
                :data:`~pcapkit.protocols.application.snmpv3.const.SNMPV3_MIMIC` or
                of :data:`~pcapkit.protocols.application.snmp.const.SNMP_MIMIC`.

        Returns:
            As those tables list them, but :obj:`None` for Scapy, which has no
            SNMPv3 dissector, and for DPKT, which has no SNMP layer. The SNMPv3
            page's Mimic Mode table cites the code.

        """
        engine = config.MIMIC or ''
        if engine == 'scapy':
            return None
        table = SNMPV3_MIMIC[site] if site in SNMPV3_MIMIC else SNMP_MIMIC[site]
        return table.get(engine)  # type: ignore[return-value]
