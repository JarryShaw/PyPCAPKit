Domain Name Constants
=====================

.. module:: pcapkit.corekit.const.domain_name

:mod:`pcapkit.corekit.const.domain_name` holds the domain name values the RFCs fix
and that code beyond DNS itself reads: the codec of
:mod:`pcapkit.corekit.schema.domain_name`, DHCP's Domain Search option, and
ICMPv6's DNS Search List option (:issue:`3520`). It is the one home of each value
(:issue:`1739`), and none is configurable.

.. versionadded:: 1.9.0

   Moved here from ``pcapkit.protocols.application.dns.const`` (:issue:`2934`).

.. autodata:: pcapkit.corekit.const.domain_name.POINTER_LIMIT
.. autodata:: pcapkit.corekit.const.domain_name.NAME_LIMIT
