Registry Management
===================

.. module:: pcapkit.foundation.registry

:mod:`pcapkit.foundation.registry` holds the registration functions for
:mod:`pcapkit`'s engines, dumpers, callbacks and protocols.

A code the shipped enumerations do not define can still be registered: most
constant enumerations return a member-like object for an in-range unknown value
rather than rejecting it (see :ref:`unrecognised-values`), so a newly assigned
number needs no regeneration.

Foundation Registries
---------------------

.. module:: pcapkit.foundation.registry.foundation

.. versionchanged:: 1.5.0

   ``NULL``, the default of every ``class_`` argument here, is now the
   :data:`pcapkit.corekit.sentinels.NULL` sentinel; in 1.4.x it was the
   string ``'(null)'`` (:issue:`833`).

.. versionchanged:: 1.7.0

   Each registrar takes the one entry its classmethod takes, under that
   classmethod's parameter name, where it took ``module`` and ``class_``, with
   no shim (:issue:`2838`).

Engine Registries
~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.foundation.registry.foundation.register_extractor_engine

Dumper Registries
~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.foundation.registry.foundation.register_dumper

.. autofunction:: pcapkit.foundation.registry.foundation.register_extractor_dumper

.. autofunction:: pcapkit.foundation.registry.foundation.register_traceflow_dumper

Callback Registries
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.foundation.registry.foundation.register_reassembly_callback

.. autofunction:: pcapkit.foundation.registry.foundation.register_traceflow_callback

.. versionremoved:: 1.7.0

   ``register_reassembly_ipv4_callback``, ``register_reassembly_ipv6_callback``,
   ``register_reassembly_tcp_callback`` and ``register_traceflow_tcp_callback``,
   which :func:`register_reassembly_callback` and
   :func:`register_traceflow_callback` replace with no alias (:issue:`2838`).

Extractor Registries
~~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.foundation.registry.foundation.register_extractor_reassembly

.. autofunction:: pcapkit.foundation.registry.foundation.register_engine_reassembly

.. autofunction:: pcapkit.foundation.registry.foundation.register_extractor_traceflow

.. autofunction:: pcapkit.foundation.registry.foundation.register_engine_traceflow

Protocol Registries
-------------------

.. module:: pcapkit.foundation.registry.protocols

:mod:`pcapkit.foundation.registry.protocols` is a package of one submodule per
layer of :mod:`pcapkit.protocols`, beside
:mod:`~pcapkit.foundation.registry.protocols.protocol` for the registries the
others build on. Every function below is exported by the package, and by
:mod:`pcapkit.foundation.registry`, as well as by its own submodule.

.. versionchanged:: 1.5.0

   ``NULL``, the default of every ``class_`` argument here, is now the
   :data:`pcapkit.corekit.sentinels.NULL` sentinel; in 1.4.x it was the
   string ``'(null)'`` (:issue:`833`).

.. versionchanged:: 1.6.0

   A package of per-layer submodules rather than a single module
   (:issue:`2578`).

.. versionchanged:: 1.7.0

   Each registrar takes the one entry its classmethod takes, under that
   classmethod's parameter name, where it took ``module`` and ``class_``; one
   taking ``meth`` refuses a pair that is not two callables (:issue:`2838`).

.. module:: pcapkit.foundation.registry.protocols.protocol

.. autofunction:: pcapkit.foundation.registry.protocols.protocol.register_protocol

.. autofunction:: pcapkit.foundation.registry.protocols.protocol.register_protocol_code

Top-Level Registries
~~~~~~~~~~~~~~~~~~~~

.. module:: pcapkit.foundation.registry.protocols.misc

These are in :mod:`~pcapkit.foundation.registry.protocols.misc` with the
PCAP-NG registries below, as :class:`~pcapkit.protocols.misc.pcap.frame.protocol.Frame`
and :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG` are in
:mod:`pcapkit.protocols.misc`.

.. autofunction:: pcapkit.foundation.registry.protocols.misc.register_linktype

.. autofunction:: pcapkit.foundation.registry.protocols.misc.register_pcap

.. autofunction:: pcapkit.foundation.registry.protocols.misc.register_pcapng

Link Layer Registries
~~~~~~~~~~~~~~~~~~~~~

.. module:: pcapkit.foundation.registry.protocols.link

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_ethertype

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_loopback

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_arphrd

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_eap_type

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_eapol

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_frad

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_ieee802_11_management

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_ieee802_11_element

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_ieee802_11_extension

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_lsap

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_mpls

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_netlink

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_ppp

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_ppp_control

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_radiotap

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_radiotap_field

.. autofunction:: pcapkit.foundation.registry.protocols.link.register_snap_pid

Internet Layer Registries
~~~~~~~~~~~~~~~~~~~~~~~~~

.. module:: pcapkit.foundation.registry.protocols.internet

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_transtype

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_ipx

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_ipv4_option

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_icmp_type

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_icmpv6_option

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_icmp_object

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_icmp_mobility

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_icmp_card_option

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_icmp_cxtp_message

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_icmp_fmipv4_option

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_hip_parameter

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_hopopt_option

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_ipv6_opts_option

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_ipv6_route_routing

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_ipv6_route_srh_tlv

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_mh_message

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_mh_option

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_mh_extension

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_mh_selector

.. autofunction:: pcapkit.foundation.registry.protocols.internet.register_mh_multicast

Transport Layer Registries
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. module:: pcapkit.foundation.registry.protocols.transport

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_apptype

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_tcp

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_tcp_option

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_tcp_mp_option

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_udp

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_udp_dstport

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_udp_option

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_t2

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_sctp

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_sctp_chunk

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_sctp_parameter

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_sctp_cause

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_dccp

.. autofunction:: pcapkit.foundation.registry.protocols.transport.register_dccp_option

Application Layer Registries
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. module:: pcapkit.foundation.registry.protocols.application

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_bgp_message

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_bgp_capability

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_bgp_attribute

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_dhcp_option

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_dhcpv6_option

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_dns_rdata

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_dns_option

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_http_frame

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_radius_attribute

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_rsvp_message

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_rsvp_object

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_tls_extension

.. autofunction:: pcapkit.foundation.registry.protocols.application.register_tls_handshake

Miscellaneous Protocol Registries
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. currentmodule:: pcapkit.foundation.registry.protocols.misc

.. autofunction:: pcapkit.foundation.registry.protocols.misc.register_pcapng_block

.. autofunction:: pcapkit.foundation.registry.protocols.misc.register_pcapng_option

.. autofunction:: pcapkit.foundation.registry.protocols.misc.register_pcapng_record

.. autofunction:: pcapkit.foundation.registry.protocols.misc.register_pcapng_secrets
