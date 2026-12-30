DHCPv6 - Dynamic Host Configuration Protocol for IPv6
=====================================================

.. module:: pcapkit.protocols.application.dhcpv6
.. module:: pcapkit.protocols.application.dhcpv6.protocol

:mod:`pcapkit.protocols.application.dhcpv6.protocol` holds
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6`, the extractor for
the Dynamic Host Configuration Protocol for IPv6 (DHCPv6) [:rfc:`9915`], which UDP
dispatches at ports 546 and 547. It is a member of the DHCP family,
:class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`, by name, as ICMPv6 is
ICMP's (:issue:`3624`). Its options are the family's
:class:`~pcapkit.protocols.application.dhcp.data.Option`, and an option's data
whose specification defines it as DHCPv4's does takes the family's data model
too. A message is of one of four formats, each read into its own data model:

.. list-table::
   :header-rows: 1

   * - Format
     - Message types
     - Data model
     - Specification
   * - client/server
     - every type the rows below do not name
     - :class:`~pcapkit.protocols.application.dhcpv6.data.ClientServerMessage`
     - :rfc:`9915#section-8`
   * - relay agent/server
     - Relay-forward, Relay-reply
     - :class:`~pcapkit.protocols.application.dhcpv6.data.RelayAgentMessage`
     - :rfc:`9915#section-9`
   * - DHCPv4 over DHCPv6
     - DHCPv4-query, DHCPv4-response
     - :class:`~pcapkit.protocols.application.dhcpv6.data.DHCPv4Message`
     - :rfc:`7341#section-6`
   * - failover
     - BNDUPD to CONTACT
     - :class:`~pcapkit.protocols.application.dhcpv6.data.FailoverMessage`
     - :rfc:`8156#section-5.2`

The message types defined after :rfc:`9915` take the client/server format, as
each names it: LEASEQUERY and LEASEQUERY-REPLY (:rfc:`5007#section-4.1.1`),
LEASEQUERY-DONE and LEASEQUERY-DATA (:rfc:`5460#section-5.1`), RECONFIGURE-REQUEST
and RECONFIGURE-REPLY (:rfc:`6977#section-6.1`), ACTIVELEASEQUERY and STARTTLS
(:rfc:`7653#section-6.1`), and ADDR-REG-INFORM and ADDR-REG-REPLY
(:rfc:`9686#section-4.2`, :rfc:`9686#section-4.3`). Bulk and active leasequery and
failover run over TCP, each message after a two-octet message-size
(:rfc:`5460#section-5.1`), and TCP dispatches no port to DHCPv6, so a stream of
them is not read as DHCPv6.

The Reserved message type and an unassigned one name no format, so are refused.
The options decoded are those :attr:`DHCPv6.__option__
<pcapkit.protocols.application.dhcpv6.protocol.DHCPv6.__option__>` registers; any
other keeps its octets, as does one its decoder cannot read, quietly. A value its
specification refuses that can be read past is read on and warned of, as
`Mimic Mode`_ lists; the DHCPv4 Message option carries a member of
:class:`~pcapkit.protocols.application.dhcp.protocol.DHCP` as its data, as the
Relay Message option carries a DHCPv6 message, since it is option data rather than
the layer after the header; a :obj:`dict` of it, as its ``to_dict()`` holds it,
builds as :class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4`, the
message :rfc:`7341#section-7.1` names (:issue:`3622`). The Identity Association for Temporary Addresses and Server
Unicast options, which :rfc:`9915` obsoletes, are decoded as :rfc:`8415` defines
them, since a capture of an older peer still carries them. The Kerberos options
carry DER-encoded names (:rfc:`6784#section-3`), read and written through the
optional |pycrate|_ (:issue:`3632`), of the ``asn1`` extra
(``pip install pypcapkit[asn1]``); without it, each keeps its octets, but for the
KDC option, whose realm name alone does, and a
:exc:`~pcapkit.utilities.warnings.MissingExtraWarning` names the command
(:issue:`3659`).

.. versionadded:: 1.11.0

.. autoclass:: pcapkit.protocols.application.dhcpv6.protocol.DHCPv6
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __option__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: info_name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: register_option
   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Data Models

   .. automethod:: __length_hint__

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_dhcpv6_type
   .. automethod:: _split_dhcpv6_options
   .. automethod:: _read_dhcpv6_options
   .. automethod:: _make_dhcpv6_options
   .. automethod:: _read_dhcpv6_flags
   .. automethod:: _make_dhcpv6_flags
   .. automethod:: _read_dhcpv6_rule
   .. automethod:: _read_dhcpv6_auth
   .. automethod:: _make_dhcpv6_remainder
   .. automethod:: _read_opt_unknown
   .. automethod:: _read_opt_duid
   .. automethod:: _read_opt_ia_na
   .. automethod:: _read_opt_ia_ta
   .. automethod:: _read_opt_iaaddr
   .. automethod:: _read_opt_codes
   .. automethod:: _read_opt_uint8
   .. automethod:: _read_opt_uint16
   .. automethod:: _read_opt_relay_msg
   .. automethod:: _read_opt_auth
   .. automethod:: _read_opt_address
   .. automethod:: _read_opt_status_code
   .. automethod:: _read_opt_empty
   .. automethod:: _read_opt_user_class
   .. automethod:: _read_opt_vendor_class
   .. automethod:: _read_opt_vendor_opts
   .. automethod:: _read_opt_identifier
   .. automethod:: _read_opt_msg_type
   .. automethod:: _read_opt_domains
   .. automethod:: _read_opt_addresses
   .. automethod:: _read_opt_ia_pd
   .. automethod:: _read_opt_iaprefix
   .. automethod:: _read_opt_domain
   .. automethod:: _read_opt_uint32
   .. automethod:: _read_opt_geoconf_civic
   .. automethod:: _read_opt_remote_id
   .. automethod:: _read_opt_client_fqdn
   .. automethod:: _read_opt_text
   .. automethod:: _read_opt_lq_query
   .. automethod:: _read_opt_client_data
   .. automethod:: _read_opt_lq_relay_data
   .. automethod:: _read_opt_mip6_info
   .. automethod:: _read_opt_mos_addresses
   .. automethod:: _read_opt_mos_domains
   .. automethod:: _read_opt_ntp_server
   .. automethod:: _read_opt_url
   .. automethod:: _read_opt_bootfile_param
   .. automethod:: _read_opt_arch_types
   .. automethod:: _read_opt_nii
   .. automethod:: _read_opt_geolocation
   .. automethod:: _read_opt_rsoo
   .. automethod:: _read_opt_pd_exclude
   .. automethod:: _read_opt_vss
   .. automethod:: _read_opt_mip6_hnp
   .. automethod:: _read_opt_rdnss_selection
   .. automethod:: _read_opt_krb_principal
   .. automethod:: _read_opt_krb_realm
   .. automethod:: _read_opt_krb_kdc
   .. automethod:: _read_opt_linklayer_addr
   .. automethod:: _read_opt_radius
   .. automethod:: _read_opt_addrsel
   .. automethod:: _read_opt_addrsel_table
   .. automethod:: _read_opt_dhcpv4_msg
   .. automethod:: _read_opt_s46_rule
   .. automethod:: _read_opt_s46_prefix
   .. automethod:: _read_opt_s46_v4v6bind
   .. automethod:: _read_opt_s46_portparams
   .. automethod:: _read_opt_s46_container
   .. automethod:: _read_opt_4rd
   .. automethod:: _read_opt_4rd_map_rule
   .. automethod:: _read_opt_4rd_non_map_rule
   .. automethod:: _read_opt_mpl_parameters
   .. automethod:: _read_opt_ani_att
   .. automethod:: _read_opt_ani_name
   .. automethod:: _read_opt_ani_bssid
   .. automethod:: _read_opt_mud_url
   .. automethod:: _read_opt_prefix64
   .. automethod:: _read_opt_binding_status
   .. automethod:: _read_opt_connect_flags
   .. automethod:: _read_opt_dns_removal_info
   .. automethod:: _read_opt_dns_flags
   .. automethod:: _read_opt_protocol_version
   .. automethod:: _read_opt_reconfigure_data
   .. automethod:: _read_opt_relationship_name
   .. automethod:: _read_opt_server_flags
   .. automethod:: _read_opt_server_state
   .. automethod:: _read_opt_sztp_redirect
   .. automethod:: _read_opt_ia_ll
   .. automethod:: _read_opt_lladdr
   .. automethod:: _read_opt_slap_quad
   .. automethod:: _read_opt_dnr
   .. automethod:: _read_opt_dist_manager
   .. automethod:: _read_opt_ia_srv6_locator
   .. automethod:: _read_opt_ialocator
   .. automethod:: _make_opt_unknown
   .. automethod:: _make_opt_duid
   .. automethod:: _make_opt_ia_na
   .. automethod:: _make_opt_ia_ta
   .. automethod:: _make_opt_iaaddr
   .. automethod:: _make_opt_codes
   .. automethod:: _make_opt_uint8
   .. automethod:: _make_opt_uint16
   .. automethod:: _make_opt_relay_msg
   .. automethod:: _make_opt_auth
   .. automethod:: _make_opt_address
   .. automethod:: _make_opt_status_code
   .. automethod:: _make_opt_empty
   .. automethod:: _make_opt_user_class
   .. automethod:: _make_opt_vendor_class
   .. automethod:: _make_opt_vendor_opts
   .. automethod:: _make_opt_identifier
   .. automethod:: _make_opt_msg_type
   .. automethod:: _make_opt_domains
   .. automethod:: _make_opt_addresses
   .. automethod:: _make_opt_ia_pd
   .. automethod:: _make_opt_iaprefix
   .. automethod:: _make_opt_domain
   .. automethod:: _make_opt_uint32
   .. automethod:: _make_opt_geoconf_civic
   .. automethod:: _make_opt_remote_id
   .. automethod:: _make_opt_client_fqdn
   .. automethod:: _make_opt_text
   .. automethod:: _make_opt_lq_query
   .. automethod:: _make_opt_client_data
   .. automethod:: _make_opt_lq_relay_data
   .. automethod:: _make_opt_mip6_info
   .. automethod:: _make_opt_mos_addresses
   .. automethod:: _make_opt_mos_domains
   .. automethod:: _make_opt_ntp_server
   .. automethod:: _make_opt_url
   .. automethod:: _make_opt_bootfile_param
   .. automethod:: _make_opt_arch_types
   .. automethod:: _make_opt_nii
   .. automethod:: _make_opt_geolocation
   .. automethod:: _make_opt_rsoo
   .. automethod:: _make_opt_pd_exclude
   .. automethod:: _make_opt_vss
   .. automethod:: _make_opt_mip6_hnp
   .. automethod:: _make_opt_rdnss_selection
   .. automethod:: _make_opt_krb_principal
   .. automethod:: _make_opt_krb_realm
   .. automethod:: _make_opt_krb_kdc
   .. automethod:: _make_opt_linklayer_addr
   .. automethod:: _make_opt_radius
   .. automethod:: _make_opt_addrsel
   .. automethod:: _make_opt_addrsel_table
   .. automethod:: _make_opt_dhcpv4_msg
   .. automethod:: _make_opt_s46_rule
   .. automethod:: _make_opt_s46_prefix
   .. automethod:: _make_opt_s46_v4v6bind
   .. automethod:: _make_opt_s46_portparams
   .. automethod:: _make_opt_s46_container
   .. automethod:: _make_opt_4rd
   .. automethod:: _make_opt_4rd_map_rule
   .. automethod:: _make_opt_4rd_non_map_rule
   .. automethod:: _make_opt_mpl_parameters
   .. automethod:: _make_opt_ani_att
   .. automethod:: _make_opt_ani_name
   .. automethod:: _make_opt_ani_bssid
   .. automethod:: _make_opt_mud_url
   .. automethod:: _make_opt_prefix64
   .. automethod:: _make_opt_binding_status
   .. automethod:: _make_opt_connect_flags
   .. automethod:: _make_opt_dns_removal_info
   .. automethod:: _make_opt_dns_flags
   .. automethod:: _make_opt_protocol_version
   .. automethod:: _make_opt_reconfigure_data
   .. automethod:: _make_opt_relationship_name
   .. automethod:: _make_opt_server_flags
   .. automethod:: _make_opt_server_state
   .. automethod:: _make_opt_sztp_redirect
   .. automethod:: _make_opt_ia_ll
   .. automethod:: _make_opt_lladdr
   .. automethod:: _make_opt_slap_quad
   .. automethod:: _make_opt_dnr
   .. automethod:: _make_opt_dist_manager
   .. automethod:: _make_opt_ia_srv6_locator
   .. automethod:: _make_opt_ialocator
   .. automethod:: _read_dhcpv6_data
   .. automethod:: _record_dhcpv6_auth
   .. automethod:: _read_dhcpv6_size
   .. automethod:: _read_dhcpv6_hwaddr
   .. automethod:: _make_dhcpv6_hwaddr
   .. automethod:: _read_dhcpv6_nested
   .. automethod:: _enter_dhcpv6_layer
   .. automethod:: _read_dhcpv6_uint
   .. automethod:: _read_dhcpv6_vectors
   .. automethod:: _make_dhcpv6_vectors
   .. automethod:: _read_dhcpv6_fqdn
   .. automethod:: _make_dhcpv6_ia
   .. automethod:: _make_dhcpv6_octets
   .. automethod:: _make_dhcpv6_name
   .. automethod:: _read_dhcpv6_message
   .. automethod:: _make_dhcpv6_message
   .. automethod:: _read_dhcpv6_ntp_suboption
   .. automethod:: _read_dhcpv6_suboptions
   .. automethod:: _make_dhcpv6_suboptions
   .. automethod:: _read_dhcpv6_prefix
   .. automethod:: _make_dhcpv6_prefix
   .. automethod:: _read_dhcpv6_sid
   .. automethod:: _read_dhcpv6_length_prefix
   .. automethod:: _make_dhcpv6_length_prefix
   .. automethod:: _read_dhcpv6_container
   .. automethod:: _read_dhcpv6_string
   .. automethod:: _make_dhcpv6_string
   .. automethod:: _read_dhcpv6_fixed
   .. automethod:: _make_dhcpv6_fixed
   .. automethod:: _read_dhcpv6_kerberos
   .. automethod:: _make_dhcpv6_kerberos
   .. automethod:: _check_dhcpv6_entry

Reconfigure Key Authentication
------------------------------

Given a :class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6Context`,
the Authentication option of the Reconfiguration Key Authentication Protocol
(:rfc:`9915#section-20.4`) is acted on (:issue:`2973`). A Reply's reconfigure key
is recorded for the DUIDs of its Server and Client Identifier options, and a
Reconfigure's HMAC-MD5 digest is verified with the key recorded for its own, over
the whole message with the digest zeroed (:rfc:`9915#section-20.4.2`). A key may
be registered by hand as well, for a capture that starts after the Reply:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6Context

   context = DHCPv6Context()
   context.register(server=server_duid, client=client_duid, key=reconfigure_key)
   extraction = pcapkit.extract('dhcpv6.pcap', context=context)

The outcome is a
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6AuthStatus`, in the
``auth_status`` key of the message's data model, with ``auth_error`` saying why
where it is not
:attr:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6AuthStatus.VERIFIED`
or :attr:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6AuthStatus.KEY_RECORDED`.
A digest that does not verify warns with a
:exc:`~pcapkit.utilities.warnings.ProtocolWarning` and is never raised, as an ESP
or AH integrity failure is not. Without a context, neither key is set.

.. autoclass:: pcapkit.protocols.application.dhcpv6.protocol.DHCPv6AuthStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.protocol.DHCPv6Context
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: keys

   .. rubric:: Methods

   .. automethod:: protocol
   .. automethod:: register
   .. automethod:: key

   .. rubric:: Data Models

   .. automethod:: __repr__

.. _mimic-mode-dhcpv6:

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
   * - DHCPv6, an IA Prefix option whose prefix length is over 128
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`9915#section-21.22`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` decodes it with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptIAPrefix`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Status Code option whose status message is not UTF-8
     - unset
     - it is read on as its octets and warned of, and refused on construction
       (:rfc:`9915#section-21.13`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` reads the message as
       ASCII with no expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptStatusCode`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a URL that is not ASCII: of the Boot File URL, Captive Portal
       and MUD URL options, the last's reserved octets aside
     - unset
     - it is read on as its octets and warned of, and refused on construction,
       since a URL is a URI (:rfc:`5970#section-3.1`, :rfc:`8910#section-2.2`,
       :rfc:`8520#section-10`, :rfc:`3986#section-2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` reads it as ASCII with
       no expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptBootFileUrl`` and the other
       classes keep it with no warning (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a MUD URL option whose URL is not of the ``https`` scheme, the
       reserved octets after a space aside
     - unset
     - it is read on and warned of, and refused on construction, since a MUD
       URL uses the ``https`` scheme (:rfc:`8520#section-1.5`,
       :rfc:`8520#section-10`), compared case-insensitively
       (:rfc:`3986#section-3.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` reads the MUDstring
       as ASCII with no expert info and no check of its scheme
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptMudUrl`` keeps the MUDstring
       in a ``StrLenField`` with no check of its scheme
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Rapid Commit option carrying data
     - unset
     - it is read on, the data kept as ``excess``, and warned of, and refused on
       construction (:rfc:`9915#section-21.14`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` decodes it with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptRapidCommit`` reads no data
       and the octets after it as the next option (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Reconfigure Accept option carrying data
     - unset
     - it is read on, the data kept as ``excess``, and warned of, and refused on
       construction (:rfc:`9915#section-21.20`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "RECONF_ACCEPT: malformed option"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptReconfAccept`` reads no data
       and the octets after it as the next option (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a User Class option with no instance
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`9915#section-21.15`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` decodes it with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptUserClass`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an empty Interface-Id option
     - unset
     - it is read and built silently, as one of any length
       (:rfc:`9915#section-21.18`)
   * -
     - ``wireshark``
     - it warns on a parse, a rebuild and a construction, and is built, as
       ``dhcpv6_option`` flags it with the expert info "INTERFACE_ID: malformed
       option" (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, as ``DHCP6OptIfaceId`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an empty Relay Agent Subscriber-ID option
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`4580#section-2`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "SUBSCRIBER_ID: malformed option"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptSubscriberID`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Client System Architecture Type option with no type
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`5970#section-3.3`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "CLIENT_ARCH_TYPE: malformed option"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptClientArchType`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Reconfigure Message option naming a type but Renew, Rebind and
       Information-request
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`9915#section-21.19`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` decodes it with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptReconfMsg`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Client FQDN option with an MBZ bit set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`4704#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` decodes it with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptClientFQDN`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Client FQDN option with the N bit set with the S bit
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`4704#section-4.1`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "ERROR: When the N-bit is set, the S-bit must be reset"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptClientFQDN`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a DHCPv4-query with an MBZ bit of its flags set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7341#section-6.3`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_dhcpv6`` reads these bits as
       a transaction ID with no expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``_dhcp6_dispatcher`` has no class for a DHCPv4-query or
       DHCPv4-response and reads it as ``Raw`` (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a DHCPv4-response with a bit of its flags set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7341#section-6.4`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_dhcpv6`` reads these bits as
       a transaction ID with no expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``_dhcp6_dispatcher`` has no class for a DHCPv4-query or
       DHCPv4-response and reads it as ``Raw`` (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a DHCPv4-query or DHCPv4-response without a DHCPv4 Message option
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7341#section-6.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_dhcpv6`` reads its options
       with no expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``_dhcp6_dispatcher`` has no class for a DHCPv4-query or
       DHCPv4-response and reads it as ``Raw`` (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an NTP Server option with no time source suboption
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`5908#section-4`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "NTP Server: malformed option"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptNTPServer`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an NTP Server option with more than one time source suboption
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`5908#section-4`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` decodes it with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptNTPServer`` keeps it with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an Address Registration option carrying data
     - unset
     - it is read on, the data kept as ``excess``, and warned of, and refused on
       construction (:rfc:`9686#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the data with no expert
       info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptAddrRegEnable`` reads no data
       and the octets after it as the next option (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_F_CONNECT_FLAGS option with an MBZ bit set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8156#section-5.5.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the bits with no expert
       info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_F_DNS_FLAGS option with an MBZ bit set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8156#section-5.5.3.3`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the bits with no expert
       info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_F_RELATIONSHIP_NAME option that is not UTF-8
     - unset
     - it is read on as its octets and warned of, and refused on construction
       (:rfc:`8156#section-5.5.14`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` reads it as UTF-8 with no expert
       info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_F_RELATIONSHIP_NAME option ending in a null
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8156#section-5.5.14`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` reads it as UTF-8 with no expert
       info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_F_SERVER_FLAGS option with an MBZ bit set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8156#section-5.5.15`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the bits with no expert
       info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an S46 Rule option whose EA-bits length is over 48
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7598#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the length with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an S46 Rule option whose IPv4 prefix length is over 32
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7598#section-4.1`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "S46_RULE: malformed option"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an S46 Rule option with a bit of its IPv4 prefix set past its
       length
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7598#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the prefix with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an S46 Port Parameters option whose PSID offset is over 15
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7598#section-4.5`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "S46_PORTPARAMS: malformed option"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an S46 Port Parameters option whose PSID length is over the
       16 bits of its PSID
     - unset
     - it is read and built silently, as its specification bounds the
       length by no range (:rfc:`7598#section-4.5`)
   * -
     - ``wireshark``
     - it warns on a parse, a rebuild and a construction, and is built, as
       ``dhcpv6_option`` flags it with the expert info "S46_PORTPARAMS: malformed
       option" (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an S46 MAP-E, MAP-T or Lightweight 4over6 Container option
       lacking an option its mechanism needs, or carrying one more often than
       it permits
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7598#section-5`, :rfc:`7598#section-6`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` reads the options it carries with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_4RD option with no OPTION_4RD_MAP_RULE option, or
       with more than one OPTION_4RD_NON_MAP_RULE option
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7600#section-4.9`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_4RD_NON_MAP_RULE option with a bit set of the six its
       figure lays out as zero
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7600#section-4.9`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_4RD_NON_MAP_RULE option whose domain PMTU is under
       1280 octets
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7600#section-4.2`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an S46 Priority option carrying no option code
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8026#section-1.3`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` reads its codes with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_GEOCONF_CIVIC option whose country code is not two
       capital ASCII letters
     - unset
     - it is read on, as its octets where they are not ASCII, and warned of, and
       refused on construction (:rfc:`4776#section-3.1`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_GEOCONF_CIVIC option with a civic address value that
       is not UTF-8
     - unset
     - it is read on as its octets and warned of, and refused on construction
       (:rfc:`4776#section-3.4`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Boot File Parameters option with a parameter that is not
       UTF-8
     - unset
     - it is read on as its octets and warned of, and refused on construction
       (:rfc:`5970#section-3.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows each parameter with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` names ``DHCP6OptBootFileParam``
       for it, a class the module does not define, so ``get_cls`` falls back to
       ``DHCP6OptUnknown`` (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a GeoLoc option whose latitude is past 90 degrees or longitude
       past 180, under a map datum its specification defines
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6225#section-2.3`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Relay-Supplied Options option carrying no option
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6422#section-3`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` reads the options it carries with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptRelaySuppliedOpt`` keeps them in a
       ``PacketListField`` with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Prefix Exclude option whose prefix length is zero or over 128
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6603#section-4.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the length with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Virtual Subnet Selection option whose VPN identifier is not
       ASCII
     - unset
     - it is read on as its octets and warned of, and refused on construction
       (:rfc:`6607#section-3.5`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the identifier with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptVSS`` keeps its VSS information in a
       ``StrLenField`` with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Virtual Subnet Selection option whose VPN identifier ends in
       a zero octet
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6607#section-3.5`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the identifier with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptVSS`` keeps its VSS information in a
       ``StrLenField`` with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Virtual Subnet Selection option of the global, default VPN
       carrying VSS information
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6607#section-3.5`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "Virtual Subnet Selection: malformed suboption"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``DHCP6OptVSS`` keeps its VSS information in a
       ``StrLenField`` with no warning
       (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an RDNSS Selection option with a reserved bit set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6731#section-4.2`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an RDNSS Selection option of the reserved preference ``0b10``
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6731#section-4.2`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an RDNSS Selection option with no domain or network
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6731#section-4.2`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Kerberos KDC option of a reserved transport type, ``0`` or ``255``
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`6784#section-3.4`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_RADIUS option carrying no attribute
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7037#section-4`)
   * -
     - ``wireshark``
     - as unset, as ``dhcpv6_option`` flags it with the expert info "RADIUS: malformed option"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an Address Selection option with a reserved bit set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7078#section-2`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an MPL Parameter Configuration option with a ``Z`` bit set
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7774#section-2.1`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an MPL Parameter Configuration option with a parameter of a
       value its specification reserves
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7774#section-2.1`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an OPTION_V6_PREFIX64 option whose ASM or SSM prefix length is
       neither 0 nor 96, or whose unicast one is neither 0 nor one of
       :rfc:`6052#section-2.2`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8115#section-3`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a DHCPv6 SZTP Redirect option with no URI, or with one that is
       not ASCII or not of the form ``https://<ip-address-or-hostname>[:<port>]``
     - unset
     - it is read on, a URI that is not ASCII as its octets, and warned of, and
       refused on construction (:rfc:`8572#section-8.3`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a QUAD option with a quadrant more than once
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`8948#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows each quadrant with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an empty QUAD option
     - unset
     - it is read and built silently, as its specification bounds its pairs by
       no minimum (:rfc:`8948#section-4.1`)
   * -
     - ``wireshark``
     - it warns on a parse, a rebuild and a construction, and is built, as
       ``dhcpv6_option`` flags it with the expert info "SLAP QUAD: malformed option"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a DHCPv6 Encrypted DNS option, not in the ADN-only mode,
       carrying no IPv6 address
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`9463#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the addresses with no
       expert info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a DHCPv6 Encrypted DNS option whose service parameter keys do
       not strictly increase
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`9460#section-2.2`, :rfc:`9463#section-4.1`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_svc_params`` flags it with the expert info
       "SvcParam keys not in strictly increasing order" (:file:`dissectors/packet-dns.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a DHCPv6 Encrypted DNS option whose service parameters carry an
       ``ipv4hint`` or ``ipv6hint``
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`9463#section-4.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_svc_params`` shows the hint
       with no expert info (:file:`dissectors/packet-dns.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a DHCPv6 Encrypted DNS option, not in the ADN-only mode,
       carrying no service parameter
     - unset
     - it is read and built silently, as its specification only recommends the
       ``alpn`` one (:rfc:`9463#section-4.1`)
   * -
     - ``wireshark``
     - it warns on a parse, a rebuild and a construction, and is built, as
       ``dhcpv6_option`` flags it with the expert info "DNR v6 error: truncated option (missing service parameters)"
       (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an Access-Technology-Type option whose reserved octet is not
       zero
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7839#section-5.1`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Network-Name or Access-Point-Name option that is not UTF-8
     - unset
     - it is read on as its octets and warned of, and refused on construction
       (:rfc:`7839#section-4.3.1`, :rfc:`7839#section-4.3.2`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, a Forward or Reverse Distribution Manager option whose
       Supported Transport has no DomTLS bit
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`9527#section-4.2`, :rfc:`9527#section-4.3`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dhcpv6_option`` shows the bits with no expert
       info (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an IA Locator option whose reserved bits are not zero
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`10038#section-4.2`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, an IA Locator option with a bit of its locator set past its
       locator block and node
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`10038#section-4.2`)
   * -
     - ``wireshark``
     - as unset, since ``dhcpv6_option`` has no case for it and shows its
       octets (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``dhcp6opts_by_code`` has no class for it, which
       ``DHCP6OptUnknown`` reads (:file:`scapy/layers/dhcp6.py`)
   * - DHCPv6, the header of BNDUPD to CONTACT
     - unset
     - it is read as the failover format, its sent-time after the transaction ID
       (:rfc:`8156#section-5.2`)
   * -
     - ``wireshark``
     - it is read and built as the client/server format, the sent-time as the
       first octets of its options, as ``dissect_dhcpv6`` reads every type but
       Relay-forward and Relay-reply (:file:`dissectors/packet-dhcpv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no DHCPv6 dissector: ``UDP.unpack`` dispatches
       no port to one (:file:`dpkt/udp.py`)
   * -
     - ``scapy``
     - as unset, since ``_dhcp6_dispatcher`` has no class for these types and
       reads them as ``Raw`` (:file:`scapy/layers/dhcp6.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.application.dhcpv6.schema

.. autoclass:: pcapkit.protocols.application.dhcpv6.schema.DHCPv6
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.dhcpv6.schema.dhcpv6_relay

.. autofunction:: pcapkit.protocols.application.dhcpv6.schema.dhcpv6_flagged

.. autofunction:: pcapkit.protocols.application.dhcpv6.schema.dhcpv6_failover

Data Models
-----------

.. module:: pcapkit.protocols.application.dhcpv6.data

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DHCPv6
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ClientServerMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.RelayAgentMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DHCPv4Message
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.QueryFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.FailoverMessage
   :members:
   :show-inheritance:

Option Data
~~~~~~~~~~~

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DUID
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DUID_LLT
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DUID_EN
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DUID_LL
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DUID_UUID
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.IANA
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.IATA
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.IAAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.IAPD
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.IAPrefix
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.OptionCodes
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.RelayedMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ReconfigureKey
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.Authentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.Address
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.Addresses
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.StatusCode
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.Empty
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.VendorClass
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.VendorOptions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.Identifier
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ReconfigureMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DomainName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DomainList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.RemoteID
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.FQDNFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ClientFQDN
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.Text
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.HomeNetworkPrefix
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.LinkLayerAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.LeasequeryQuery
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ClientData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.LeasequeryRelayData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.HomeNetworkInformation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.MoSAddressSuboption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.MoSAddresses
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.MoSDomainSuboption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.MoSDomains
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.NTPServer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.NTPServerSuboption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.EncapsulatedDHCPv4
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.S46Rule
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.S46Prefix
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.S46V4V6Binding
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.S46PortParameters
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.S46Container
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.FourRD
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.FourRDMapRule
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.FourRDNonMapRule
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.AccessTechnologyType
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.AccessPointBSSID
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.BindingStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ConnectFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DNSRemovalInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DNSFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ProtocolVersion
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ReconfigureData
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ServerFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.ServerState
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.CivicAddressElement
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.GeoconfCivic
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.BootFileParameters
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.GeoLocation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.RelaySuppliedOptions
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.PDExclude
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.VirtualSubnetSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.RDNSSSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.KerberosPrincipalName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.KerberosRealm
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.KerberosKDC
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.RADIUSAttribute
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.RADIUS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.AddressSelection
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.AddressSelectionTable
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.MPLParameters
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.Prefix64
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.SZTPRedirect
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.SLAPQuadrant
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.SLAPQuadrants
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.SvcParam
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.EncryptedDNS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.IALL
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.LinkLayerAddresses
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.DistributionManager
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.IASRv6Locator
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.dhcpv6.data.IALocator
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.dhcpv6.const

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.application.dhcpv6.const.DHCPV6_MIMIC_ACCEPT`` and
   ``pcapkit.protocols.application.dhcpv6.const.DHCPV6_MIMIC_FLAG``, no longer defined
   or exported there; import
   :data:`pcapkit.protocols.application.dhcpv6.mimic.DHCPV6_MIMIC_ACCEPT` and
   :data:`pcapkit.protocols.application.dhcpv6.mimic.DHCPV6_MIMIC_FLAG` (:issue:`4338`).

.. autodata:: pcapkit.protocols.application.dhcpv6.const.CLIENT_SERVER_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.RELAY_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.FAILOVER_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.OPTION_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.RELAY_TYPES

.. autodata:: pcapkit.protocols.application.dhcpv6.const.DHCPV4_TYPES

.. autodata:: pcapkit.protocols.application.dhcpv6.const.FAILOVER_TYPES

.. autodata:: pcapkit.protocols.application.dhcpv6.const.UNICAST_FLAG

.. autodata:: pcapkit.protocols.application.dhcpv6.const.RKAP_ALGORITHM

.. autodata:: pcapkit.protocols.application.dhcpv6.const.RKAP_RDM

.. autodata:: pcapkit.protocols.application.dhcpv6.const.RKAP_INFO_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.RKAP_KEY

.. autodata:: pcapkit.protocols.application.dhcpv6.const.RKAP_HMAC_MD5

.. autodata:: pcapkit.protocols.application.dhcpv6.const.RECONFIGURE_TYPES

.. autodata:: pcapkit.protocols.application.dhcpv6.const.LQ_QUERY_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.TIME_SOURCES

.. autodata:: pcapkit.protocols.application.dhcpv6.const.SOFTWIRE_CONTAINERS

.. autodata:: pcapkit.protocols.application.dhcpv6.const.MIN_DOMAIN_PMTU

.. autodata:: pcapkit.protocols.application.dhcpv6.const.GEOLOC_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.GEOLOC_VERSION

.. autodata:: pcapkit.protocols.application.dhcpv6.const.GEOLOC_DATUMS

.. autodata:: pcapkit.protocols.application.dhcpv6.const.VSS_NVT_ASCII

.. autodata:: pcapkit.protocols.application.dhcpv6.const.VSS_VPN_ID

.. autodata:: pcapkit.protocols.application.dhcpv6.const.VSS_GLOBAL

.. autodata:: pcapkit.protocols.application.dhcpv6.const.VPN_ID_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.KRB_KDC_LENGTH

.. autodata:: pcapkit.protocols.application.dhcpv6.const.KRB_TRANSPORT_RESERVED

.. autodata:: pcapkit.protocols.application.dhcpv6.const.MPL_PARAMETERS

.. autodata:: pcapkit.protocols.application.dhcpv6.const.PREFIX64_MULTICAST_LENGTHS

.. autodata:: pcapkit.protocols.application.dhcpv6.const.PREFIX64_UNICAST_LENGTHS

.. autodata:: pcapkit.protocols.application.dhcpv6.const.DNR_HINTS

.. autodata:: pcapkit.protocols.application.dhcpv6.const.DOMTLS_TRANSPORT

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.dhcpv6.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.dhcpv6.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.protocols.application.dhcpv6.mimic.DHCPV6_MIMIC_ACCEPT
   :no-value:

.. autodata:: pcapkit.protocols.application.dhcpv6.mimic.DHCPV6_MIMIC_FLAG
   :no-value:

