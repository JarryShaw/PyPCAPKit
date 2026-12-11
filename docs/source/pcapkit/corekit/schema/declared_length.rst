Options Read by Their Length
============================

.. module:: pcapkit.corekit.schema.declared_length

:mod:`pcapkit.corekit.schema.declared_length` carries an option that
:class:`~pcapkit.corekit.fields.collections.OptionField` read by a Length
disagreeing with its fields through to the option's data, so that a protocol
rebuilt from that data writes the octets the Length declared (:issue:`3259`). The
option lists of TCP, IPv4, HOPOPT, IPv6-Opts, the Mobility Header, HIP, ICMPv6
Neighbor Discovery, SCTP and PCAP-NG read their options so (:issue:`3258`). SSL
keeps so, under every value, a ``ServerHello``'s ``key_share`` holding octets
after its ``KeyShareEntry`` (:issue:`3474`), and, under ``scapy``, an
``OCSPStatusRequest`` whose ``request_extensions_length`` disagrees with its
octets (:issue:`3351`), as IPv6-Route keeps the routing data of a cut header
read under ``scapy`` where its routing type's fields would build more
(:issue:`3398`). A maker writes those octets through :func:`check_declared`,
which refuses, on a construction, octets that read as other fields than the
data's, under every :envvar:`PCAPKIT_MIMIC` value (:issue:`3519`).

.. versionadded:: 1.10.0

.. autofunction:: pcapkit.corekit.schema.declared_length.declared_octets
.. autofunction:: pcapkit.corekit.schema.declared_length.keep_declared
.. autofunction:: pcapkit.corekit.schema.declared_length.replay_declared
.. autofunction:: pcapkit.corekit.schema.declared_length.check_declared
