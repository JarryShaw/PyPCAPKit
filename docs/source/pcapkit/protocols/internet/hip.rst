HIP - Host Identity Protocol
============================

.. module:: pcapkit.protocols.internet.hip
.. module:: pcapkit.protocols.internet.hip.protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.internet.hip.Locator``, with no alias: it is in this module, and
   :mod:`pcapkit.protocols.internet.hip` exports the protocol class alone
   (:issue:`2534`).

:mod:`pcapkit.protocols.internet.hip.protocol` contains
:class:`~pcapkit.protocols.internet.hip.protocol.HIP`,
which implements the extractor for Host Identity
Protocol (HIP) [*]_, and the keys it verifies HMACs and
signatures with (`Verifying HMACs and Signatures`_). The
HIP structure:

======= ========= ====================== ==================================
Octets      Bits        Name                    Description
======= ========= ====================== ==================================
  0           0   ``hip.next``              Next Header
  1           8   ``hip.length``            Header Length
  2          16   ``hip.packet_fixed``      Fixed Bit (``0``)
  2          17   ``hip.type``              Packet Type
  3          24   ``hip.version``           Version
  3          28   ``hip.reserved``          Reserved
  3          31   ``hip.version_fixed``     Fixed Bit (``1``)
  4          32   ``hip.chksum``            Checksum
  6          48   ``hip.control``           Controls
  8          64   ``hip.shit``              Sender's Host Identity Tag
  24        192   ``hip.rhit``              Receiver's Host Identity Tag
  40        320   ``hip.parameters``        HIP Parameters
======= ========= ====================== ==================================

.. autoclass:: pcapkit.protocols.internet.hip.protocol.HIP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. autoattribute:: __parameter__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: length
   .. autoproperty:: payload
   .. autoproperty:: protocol
   .. autoproperty:: protochain

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_parameter
   .. automethod:: id
   .. automethod:: index_member
   .. automethod:: unpack

   .. rubric:: Data Models

   .. automethod:: __post_init__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_hip_param
   .. automethod:: _make_hip_param
   .. automethod:: _verify_hip_param
   .. automethod:: _read_param_unassigned
   .. automethod:: _read_param_esp_info
   .. automethod:: _read_param_r1_counter
   .. automethod:: _read_param_locator_set
   .. automethod:: _read_param_puzzle
   .. automethod:: _read_param_solution
   .. automethod:: _read_param_seq
   .. automethod:: _read_param_ack
   .. automethod:: _read_param_dh_group_list
   .. automethod:: _read_param_diffie_hellman
   .. automethod:: _read_param_hip_transform
   .. automethod:: _read_param_hip_cipher
   .. automethod:: _read_param_nat_traversal_mode
   .. automethod:: _read_param_transaction_pacing
   .. automethod:: _read_param_encrypted
   .. automethod:: _read_param_host_id
   .. automethod:: _read_param_hit_suite_list
   .. automethod:: _read_param_cert
   .. automethod:: _read_param_notification
   .. automethod:: _read_param_echo_request_signed
   .. automethod:: _read_param_reg_info
   .. automethod:: _read_param_reg_request
   .. automethod:: _read_param_reg_response
   .. automethod:: _read_param_reg_failed
   .. automethod:: _read_param_reg_from
   .. automethod:: _read_param_echo_response_signed
   .. automethod:: _read_param_transport_format_list
   .. automethod:: _read_param_esp_transform
   .. automethod:: _read_param_seq_data
   .. automethod:: _read_param_ack_data
   .. automethod:: _read_param_payload_mic
   .. automethod:: _read_param_transaction_id
   .. automethod:: _read_param_overlay_id
   .. automethod:: _read_param_route_dst
   .. automethod:: _read_param_hip_transport_mode
   .. automethod:: _read_param_hip_mac
   .. automethod:: _read_param_hip_mac_2
   .. automethod:: _read_param_hip_signature_2
   .. automethod:: _read_param_hip_signature
   .. automethod:: _read_param_echo_response_unsigned
   .. automethod:: _read_param_echo_request_unsigned
   .. automethod:: _read_param_relay_from
   .. automethod:: _read_param_relay_to
   .. automethod:: _read_param_overlay_ttl
   .. automethod:: _read_param_route_via
   .. automethod:: _read_param_from
   .. automethod:: _read_param_rvs_hmac
   .. automethod:: _read_param_via_rvs
   .. automethod:: _read_param_relay_hmac
   .. automethod:: _make_param_unassigned
   .. automethod:: _make_param_esp_info
   .. automethod:: _make_param_r1_counter
   .. automethod:: _make_param_locator_set
   .. automethod:: _make_param_puzzle
   .. automethod:: _make_param_solution
   .. automethod:: _make_param_seq
   .. automethod:: _make_param_ack
   .. automethod:: _make_param_dh_group_list
   .. automethod:: _make_param_diffie_hellman
   .. automethod:: _make_param_hip_transform
   .. automethod:: _make_param_hip_cipher
   .. automethod:: _make_param_nat_traversal_mode
   .. automethod:: _make_param_transaction_pacing
   .. automethod:: _make_param_encrypted
   .. automethod:: _make_param_host_id
   .. automethod:: _make_param_hit_suite_list
   .. automethod:: _make_param_cert
   .. automethod:: _make_param_notification
   .. automethod:: _make_param_echo_request_signed
   .. automethod:: _make_param_reg_info
   .. automethod:: _make_param_reg_request
   .. automethod:: _make_param_reg_response
   .. automethod:: _make_param_reg_failed
   .. automethod:: _make_param_reg_from
   .. automethod:: _make_param_echo_response_signed
   .. automethod:: _make_param_transport_format_list
   .. automethod:: _make_param_esp_transform
   .. automethod:: _make_param_seq_data
   .. automethod:: _make_param_ack_data
   .. automethod:: _make_param_payload_mic
   .. automethod:: _make_param_transaction_id
   .. automethod:: _make_param_overlay_id
   .. automethod:: _make_param_route_dst
   .. automethod:: _make_param_hip_transport_mode
   .. automethod:: _make_param_hip_mac
   .. automethod:: _make_param_hip_mac_2
   .. automethod:: _make_param_hip_signature_2
   .. automethod:: _make_param_hip_signature
   .. automethod:: _make_param_echo_response_unsigned
   .. automethod:: _make_param_echo_request_unsigned
   .. automethod:: _make_param_relay_from
   .. automethod:: _make_param_relay_to
   .. automethod:: _make_param_overlay_ttl
   .. automethod:: _make_param_route_via
   .. automethod:: _make_param_from
   .. automethod:: _make_param_rvs_hmac
   .. automethod:: _make_param_via_rvs
   .. automethod:: _make_param_relay_hmac
   .. automethod:: _make_hip_param_data
   .. automethod:: _verify_hip_mac
   .. automethod:: _verify_hip_signature
   .. automethod:: _auth_scope

Verifying HMACs and Signatures
------------------------------

``HIP_MAC``, ``HIP_MAC_2``, ``RVS_HMAC``, ``RELAY_HMAC``, ``HIP_SIGNATURE`` and
``HIP_SIGNATURE_2`` are verified with keys the caller supplies through the
protocol-keyed context channel of :mod:`pcapkit.corekit.context`
(:rfc:`7401#section-6.4`). Each records the outcome as its ``hmac_status`` or
``signature_status``, and nothing else of the parse changes:

.. code-block:: python

   import pcapkit
   from pcapkit.const.hip.parameter import Parameter
   from pcapkit.const.hip.registration import Registration
   from pcapkit.protocols.internet.hip.protocol import (HIPAssociation, HIPContext,
                                                        HIPIdentity, HIPRegistration)

   r1 = ...  # the HIP layer of an R1 packet, parsed without a context
   rendezvous = HIPAssociation(responder_hit, rvs_hit,  # the Responder's, with its RVS
                               integrity_gl=bytes.fromhex('...'),
                               integrity_lg=bytes.fromhex('...'))
   context = HIPContext(
       HIPIdentity(r1.info.shit, r1.info.parameters[Parameter.HOST_ID]),
       HIPAssociation(initiator_hit, responder_hit,
                      integrity_gl=bytes.fromhex('...'), integrity_lg=bytes.fromhex('...')),
       HIPRegistration(rendezvous, registrar=rvs_hit, reg_type=[Registration.RENDEZVOUS]),
   )
   extraction = pcapkit.extract('hip.pcap', context=context)

An HMAC needs the association's integrity keys, or the Diffie-Hellman session key
they derive from (:meth:`HIPAssociation.from_keymat
<pcapkit.protocols.internet.hip.protocol.HIPAssociation.from_keymat>`), and uses only
the standard library. ``RVS_HMAC`` (:rfc:`8004#section-4.2.1`) and ``RELAY_HMAC``
(:rfc:`9028#section-5.8`) cover what ``HIP_MAC`` does, under the association a host
holds with its rendezvous server or relay rather than with its peer: its registration
(:rfc:`8003`), a :class:`HIPRegistration
<pcapkit.protocols.internet.hip.protocol.HIPRegistration>`. Each side sends under its
own key, so what the server relays to its client is under the server's. A packet's
HITs need not name the registration, as when one server serves both hosts or one host
holds several servers, so each registration it may flow through is tried, and the
HMAC is valid if any verifies it.

``HIP_MAC_2`` also needs the Responder's ``HOST_ID``, and a signature its sender's.
Verifying a signature needs the optional |cryptography|_ dependency:

============== ================================ ============ ====================================
Algorithm      Hash                             Implemented  Encoding
============== ================================ ============ ====================================
RSA            SHA-256, RSASSA-PSS              ✅           :rfc:`3110` key
DSA            SHA-256                          ✅           :rfc:`2536` key and signature
ECDSA          SHA-384                          ✅           NIST P-256 and P-384, :rfc:`6090` key
ECDSA_LOW      SHA-1                            ❌           SECP160R1, which |cryptography|_ lacks
EdDSA          none, :rfc:`8032`                ✅           EdDSA25519 and EdDSA448, not the
                                                             pre-hashed curves
============== ================================ ============ ====================================

A signature digests with the hash of its Host Identity's HIT Suite, as Table 10 of
:rfc:`7401#section-5.2.10` groups them, and EdDSA (:rfc:`9374`) with none of its own.
Only HIP version 2 is verified.

.. autoclass:: pcapkit.protocols.internet.hip.protocol.HIPContext
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: identities
   .. autoproperty:: associations
   .. autoproperty:: registrations

   .. rubric:: Methods

   .. automethod:: protocol
   .. automethod:: register
   .. automethod:: match_identity
   .. automethod:: match_association
   .. automethod:: match_registrations

   .. rubric:: Data Models

   .. automethod:: __repr__

.. autoclass:: pcapkit.protocols.internet.hip.protocol.HIPIdentity
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: hit
   .. autoproperty:: host_id

   .. rubric:: Methods

   .. automethod:: verify

   .. rubric:: Data Models

   .. automethod:: __repr__

   .. rubric:: Utilities

   .. automethod:: _verify_signature
   .. automethod:: _verify_ecdsa
   .. automethod:: _rsa_numbers
   .. automethod:: _dsa_numbers
   .. automethod:: _ecdsa_points

.. autoclass:: pcapkit.protocols.internet.hip.protocol.HIPAssociation
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: initiator
   .. autoproperty:: responder
   .. autoproperty:: suite
   .. autoproperty:: integrity_gl
   .. autoproperty:: integrity_lg

   .. rubric:: Methods

   .. automethod:: from_keymat
   .. automethod:: matches
   .. automethod:: compute_hmac

   .. rubric:: Data Models

   .. automethod:: __repr__

   .. rubric:: Utilities

   .. automethod:: _resolve_suite
   .. automethod:: _hkdf

.. autoclass:: pcapkit.protocols.internet.hip.protocol.HIPRegistration
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: association
   .. autoproperty:: requester
   .. autoproperty:: registrar
   .. autoproperty:: reg_type

   .. rubric:: Methods

   .. automethod:: matches
   .. automethod:: compute_hmac

   .. rubric:: Data Models

   .. automethod:: __repr__

.. autoclass:: pcapkit.protocols.internet.hip.protocol.HIPAuthStatus
   :members:
   :show-inheritance:

.. _mimic-mode-hip:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - HIP, a parameter's ``Length``,
       :func:`~pcapkit.protocols.internet.hip.mimic.parameter_length_mimic`
     - unset
     - as for :ref:`TCP <mimic-mode-tcp>` (:rfc:`7401#section-5.2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_hip_common`` steps over
       each parameter by its Length and ``dissect_hip_tlv`` checks the Length
       of none the list reports. Its ``ei_hip_tlv_host_id_hdr_alg`` flags a
       HOST_ID's algorithm, whatever its Length, and
       ``ei_hip_tlv_sig_len`` a version 2 HIP_SIGNATURE shorter than its
       algorithm, which :mod:`pcapkit` refuses under every value, as its
       signature's length runs negative. A short one whose fields run past
       the packet throws, which :mod:`pcapkit` does not follow, as its fields
       sized by the Length do not tell where Wireshark's end. It reads a
       LOCATOR_SET's locators while its Length less four octets runs past
       them, one past the record on into the next parameter and none starting
       in the Length's last four octets, which :mod:`pcapkit` does not follow,
       as the Length declares those octets locators (:rfc:`8046#section-4`)
       and the next parameter starts at the record's end, up to which it reads
       each locator starting inside the Length (:issue:`3634`,
       :file:`dissectors/packet-hip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no HIP: ``IP6.unpack`` reads the extension
       headers ``EXT_HDRS`` lists, which leave it out (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no HIP layer: ``IPv6`` hands its payload on
       as ``Raw`` (:file:`scapy/layers/inet6.py`)
   * - HIP, a HIP_TRANSFORM of more than six Suite IDs,
       :meth:`HIP._read_param_hip_transform
       <pcapkit.protocols.internet.hip.protocol.HIP._read_param_hip_transform>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`5201#section-5.2.7`). ``suite_id`` holds the first six, which a
       recipient accepts, and ``excess`` the octets of the rest, so a rebuild
       keeps them
   * -
     - ``wireshark``
     - it is read and built silently, with every Suite ID in ``suite_id``, as
       ``dissect_hip_tlv`` lists each one a HIP_TRANSFORM's Length holds and
       counts none (:file:`dissectors/packet-hip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no HIP, as for a parameter's Length
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no HIP layer, as for a parameter's Length
       (:file:`scapy/layers/inet6.py`)
   * - HIP, a HIP_CIPHER of more than six Cipher IDs,
       :meth:`HIP._read_param_hip_cipher
       <pcapkit.protocols.internet.hip.protocol.HIP._read_param_hip_cipher>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`7401#section-5.2.8`). ``cipher_id`` holds the first six, which a
       recipient accepts, and ``excess`` the octets of the rest, so a rebuild
       keeps them. Every ENCRYPTED takes the first and reads an IV by it
       (:rfc:`7401#section-5.2.8`, :rfc:`7401#section-5.3.3`), warning on a
       parse, a rebuild and a construction where the HIP_CIPHER lists more than
       one, as an I2's HIP_CIPHER carries the single suite it chose
   * -
     - ``wireshark``
     - it is read and built silently, with every Cipher ID in ``cipher_id``, as
       ``dissect_hip_tlv`` lists each one a HIP_CIPHER's Length holds and
       counts none. Every ENCRYPTED still takes the first Cipher ID and reads
       an IV by it, which Wireshark reads with the data as Encrypted Parameter
       Data, as it reads no cipher for one and so gives none to follow. It
       warns of a HIP_CIPHER listing more than one under every value, as for a
       missing one (:file:`dissectors/packet-hip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no HIP, as for a parameter's Length
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no HIP layer, as for a parameter's Length
       (:file:`scapy/layers/inet6.py`)
   * - HIP, an ENCRYPTED given a cipher other than its HIP_CIPHER's first,
       :meth:`HIP._read_param_encrypted
       <pcapkit.protocols.internet.hip.protocol.HIP._read_param_encrypted>`
     - unset
     - it warns on a rebuild and is refused on a construction
       (:rfc:`7401#section-5.2.8`), as a parse reads it with that Cipher ID,
       the one the Initiator chose for every ENCRYPTED
   * -
     - ``wireshark``
     - it is rebuilt and built silently, as ``dissect_hip_tlv`` reads an
       ENCRYPTED as opaque data and compares no cipher, and a parse reads it
       with the first Cipher ID and rebuilds its octets. One whose Length
       cannot hold that ID's IV is still refused, as a parse refuses its
       octets under every value (:file:`dissectors/packet-hip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no HIP, as for a parameter's Length
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no HIP layer, as for a parameter's Length
       (:file:`scapy/layers/inet6.py`)
   * - HIP, a NAT_TRAVERSAL_MODE of more than six Mode IDs,
       :meth:`HIP._read_param_nat_traversal_mode
       <pcapkit.protocols.internet.hip.protocol.HIP._read_param_nat_traversal_mode>`
     - unset
     - it warns on a parse and is refused on a construction
       (:rfc:`5770#section-5.4`). ``mode_id`` holds the first six, which a
       recipient accepts, and ``excess`` the octets of the rest, so a rebuild
       keeps them
   * -
     - ``wireshark``
     - it is read and built silently, with every Mode ID in ``mode_id``, as
       ``dissect_hip_tlv`` lists each one a NAT_TRAVERSAL_MODE's Length holds
       and counts none (:file:`dissectors/packet-hip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no HIP, as for a parameter's Length
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no HIP layer, as for a parameter's Length
       (:file:`scapy/layers/inet6.py`)
   * - HIP, an ESP_TRANSFORM of more than six Suite IDs,
       :meth:`HIP._read_param_esp_transform
       <pcapkit.protocols.internet.hip.protocol.HIP._read_param_esp_transform>`
     - unset
     - it warns on a parse and is refused on a construction, with every Suite
       ID in ``suite_id``, as a recipient handles more than six
       (:rfc:`7402#section-5.1.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_hip_tlv`` lists each Suite
       ID an ESP_TRANSFORM's Length holds and counts none
       (:file:`dissectors/packet-hip.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no HIP, as for a parameter's Length
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy has no HIP layer, as for a parameter's Length
       (:file:`scapy/layers/inet6.py`)

Type Stubs
----------

.. autoclass:: pcapkit.protocols.internet.hip.protocol.Locator
   :members:
   :show-inheritance:

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.hip.schema

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.internet.hip.schema.parameter_length_mimic``, no
   longer defined or exported there; import
   :func:`pcapkit.protocols.internet.hip.mimic.parameter_length_mimic`
   (:issue:`4338`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.internet.hip``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.hip.schema.HIP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.UnassignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.ESPInfoParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.R1CounterParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.LocatorSetParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.Locator
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.LocatorData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.PuzzleParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.SolutionParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.SEQParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.ACKParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.DHGroupListParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.DiffieHellmanParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HIPTransformParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HIPCipherParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.NATTraversalModeParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.TransactionPacingParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.EncryptedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HostIDParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HostIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.ECDSACurveHostIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.ECDSALowCurveHostIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.EdDSACurveHostIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HITSuiteListParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.CertParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.NotificationParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.EchoRequestSignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RegInfoParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RegRequestParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RegResponseParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RegFailedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RegFromParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.EchoResponseSignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.TransportFormatListParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.ESPTransformParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.SeqDataParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.AckDataParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.PayloadMICParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.TransactionIDParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.OverlayIDParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RouteDstParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HIPTransportModeParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HIPMACParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HIPMAC2Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HIPSignature2Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.HIPSignatureParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.EchoRequestUnsignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.EchoResponseUnsignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RelayFromParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RelayToParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.OverlayTTLParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RouteViaParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.FromParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RVSHMACParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.ViaRVSParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RelayHMACParameter
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.internet.hip.schema.PacketType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.VersionType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.ControlsType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.LocatorFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.DIData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.schema.RouteFlags
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.internet.hip.schema.locator_value_selector
.. autofunction:: pcapkit.protocols.internet.hip.schema.host_id_hi_selector
.. autofunction:: pcapkit.protocols.internet.hip.schema.registration_type_list_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.reg_info_list_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.two_octet_prefix_list_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.transport_format_list_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.encrypted_data_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.entries_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.parameter_total_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.parameter_padding_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.parameter_length
.. autofunction:: pcapkit.protocols.internet.hip.schema.locator_set_len_callback
.. autofunction:: pcapkit.protocols.internet.hip.schema.locator_set_padding_len
.. autofunction:: pcapkit.protocols.internet.hip.schema.locator_set_extent

Data Models
-----------

.. module:: pcapkit.protocols.internet.hip.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.internet.hip``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.internet.hip.data.HIP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.Control
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.UnassignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.ESPInfoParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.R1CounterParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.LocatorSetParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.Locator
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.LocatorData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.PuzzleParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.SolutionParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.SEQParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.ACKParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.DHGroupListParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.DiffieHellmanParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HIPTransformParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HIPCipherParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.NATTraversalModeParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.TransactionPacingParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.EncryptedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HostIDParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HostIdentity
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HITSuiteListParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.CertParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.NotificationParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.EchoRequestSignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RegInfoParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.Lifetime
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RegRequestParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RegResponseParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RegFailedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RegFromParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.EchoResponseSignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.TransportFormatListParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.ESPTransformParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.SeqDataParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.AckDataParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.PayloadMICParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.TransactionIDParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.OverlayIDParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RouteDstParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HIPTransportModeParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HIPMACParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HIPMAC2Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HIPSignature2Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.HIPSignatureParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.EchoRequestUnsignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.EchoResponseUnsignedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RelayFromParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RelayToParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.OverlayTTLParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RouteViaParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.FromParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RVSHMACParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.ViaRVSParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.hip.data.RelayHMACParameter
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.internet.hip.const

.. versionadded:: 1.7.0

.. autodata:: pcapkit.protocols.internet.hip.const.LOCATOR_SET_LEN
.. autodata:: pcapkit.protocols.internet.hip.const.ORCHID_PREFIX
.. autodata:: pcapkit.protocols.internet.hip.const.HIT_SUITE_HASH
.. autodata:: pcapkit.protocols.internet.hip.const.HI_ALGORITHM_SUITE
.. autodata:: pcapkit.protocols.internet.hip.const.CIPHER_KEY_LEN
.. autodata:: pcapkit.protocols.internet.hip.const.ECDSA_CURVE_LEN
.. autodata:: pcapkit.protocols.internet.hip.const.EDDSA_CURVE_LEN
.. autodata:: pcapkit.protocols.internet.hip.const.REGISTRATION_HMAC
.. autodata:: pcapkit.protocols.internet.hip.const.ID_LIST_LIMIT

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.internet.hip.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.hip.mimic.MIMIC_RULES
   :no-value:

.. autofunction:: pcapkit.protocols.internet.hip.mimic.parameter_length_mimic

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Host_Identity_Protocol
