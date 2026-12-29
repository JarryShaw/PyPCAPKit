SSH - Secure Shell Transport Layer Protocol
===========================================

.. module:: pcapkit.protocols.application.ssh
.. module:: pcapkit.protocols.application.ssh.protocol

:mod:`pcapkit.protocols.application.ssh.protocol` contains
:class:`~pcapkit.protocols.application.ssh.protocol.SSH`, which implements an
extractor for the cleartext part of the Secure Shell (SSH) Transport Layer
Protocol [:rfc:`4253`] at TCP port 22: the protocol version exchange, and the
binary packets sent before the first key exchange ends, whose message number
is read and whose payload after it is kept undecoded. The packets after
``SSH_MSG_NEWKEYS`` are encrypted, and are kept as
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

.. versionadded:: 1.11.0

.. autoclass:: pcapkit.protocols.application.ssh.protocol.SSH
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: index_member

   .. rubric:: Utilities

   .. automethod:: _make_data

.. _mimic-mode-ssh:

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
   * - SSH, :class:`~pcapkit.protocols.application.ssh.protocol.SSH`
     - unset
     - an identification string of more than 255 octets or holding a null
       character, a software version that is not printable US-ASCII without
       whitespace and the minus sign, and an identification string of
       protocol version ``2.0`` not terminated by CR LF
       (:rfc:`4253#section-4.2`), and a binary packet of less than 4 octets
       of padding (:rfc:`4253#section-6`), warn on a parse and are refused on
       a construction; a packet length of 32768 or more, which
       :rfc:`4253#section-6.1` allows, is read and built silently
   * -
     - ``wireshark``
     - each rule is read and built silently, as ``ssh_dissect_protocol`` and
       ``ssh_dissect_key_exchange`` check none of them; a packet length of
       32768 or more warns on a parse, a rebuild and a construction, and is
       built, as ``ssh_dissect_key_exchange`` flags it as overly large
       (:file:`dissectors/packet-ssh.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no SSH dissector: ``TCP.unpack`` keeps a
       segment's payload as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - each rule is read and built silently, as ``SSHVersionExchange`` and
       ``SSH`` check none of them, and a packet length of 32768 or more too
       (:file:`scapy/layers/ssh.py`)

Auxiliary Data
--------------

.. autoclass:: pcapkit.protocols.application.ssh.protocol.Type
   :members:
   :show-inheritance:

Header Schemas
--------------

.. module:: pcapkit.protocols.application.ssh.schema

.. autoclass:: pcapkit.protocols.application.ssh.schema.SSH
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.application.ssh.schema.ssh_packet_length
.. autofunction:: pcapkit.protocols.application.ssh.schema.ssh_exchange_length
.. autofunction:: pcapkit.protocols.application.ssh.schema.ssh_layer_length

Data Models
-----------

.. module:: pcapkit.protocols.application.ssh.data

.. autoclass:: pcapkit.protocols.application.ssh.data.SSH
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssh.data.VersionExchange
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.application.ssh.data.BinaryPacket
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.application.ssh.const

.. autodata:: pcapkit.protocols.application.ssh.const.SSH_IDENTIFICATION
   :no-value:

.. autodata:: pcapkit.protocols.application.ssh.const.SSH_IDENTIFICATION_MAX

.. autodata:: pcapkit.protocols.application.ssh.const.SSH_PROTOVERSIONS
   :no-value:

.. autodata:: pcapkit.protocols.application.ssh.const.SSH_COMPAT_VERSION

.. autodata:: pcapkit.protocols.application.ssh.const.SSH_SOFTWARE_VERSION
   :no-value:

.. autodata:: pcapkit.protocols.application.ssh.const.SSH_BLOCK_SIZE

.. autodata:: pcapkit.protocols.application.ssh.const.SSH_PADDING_MIN

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.ssh.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ssh.mimic.MIMIC_RULES
   :no-value:

