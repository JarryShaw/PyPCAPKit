# -*- coding: utf-8 -*-
"""Vendored ASN.1 Modules of SNMPv2c and SNMPv3
==================================================

.. module:: pcapkit.protocols.application.snmp.asn1

:mod:`pcapkit.protocols.application.snmp.asn1` holds
:mod:`~pcapkit.protocols.application.snmp.asn1._snmp`, the module |pycrate|_'s
``pycrate_asn1c`` compiles from the ASN.1 of SNMPv2c and SNMPv3, which
``pycrate_asn1dir`` does not ship, beside the sources it is compiled from, in
``IETF_SNMP/``:

.. list-table::
   :header-rows: 1

   * - Source
     - ASN.1 module
     - Specification
   * - ``COMMUNITY-BASED-SNMPv2.asn``
     - ``COMMUNITY-BASED-SNMPv2``
     - :rfc:`1901#section-3`
   * - ``SNMPv2-PDU.asn``
     - ``SNMPv2-PDU``
     - :rfc:`3416#section-3`, with its verified erratum 2757
   * - ``SNMPv3MessageSyntax.asn``
     - ``SNMPv3MessageSyntax``
     - :rfc:`3412#section-6`
   * - ``USMSecurityParametersSyntax.asn``
     - ``USMSecurityParametersSyntax``
     - :rfc:`3414#section-2.4`

Each source is its section as published, but for what a ``-- pycrate:`` comment
at its head names: the stray brace closing :rfc:`1901`'s ``Message``, commented
out, and the unnamed ``CHOICE`` of :rfc:`3416`'s ``VarBind``, named
``valueType`` as Wireshark's ``snmp.asn`` names it. The ``SNMPv2-TM`` of
:rfc:`3417` defines macros and no type, so it is not compiled; the encoding rules
of its section 8 are checked by the dissectors.

:mod:`~pcapkit.protocols.application.snmp.asn1._snmp` is the compiler's output,
kept verbatim so that it can be diffed against a recompile. It imports |pycrate|_
at its head, where a public module guards the import, so it is private, and
:func:`~pcapkit.protocols.application.snmp.protocol.load_pycrate` imports it only
where |pycrate|_ is installed. It is compiled with ``pycrate_asn1c`` 0.8.1, from
this directory, by:

.. code-block:: shell

   pycrate_asn1compile.py -i IETF_SNMP/COMMUNITY-BASED-SNMPv2.asn \
       IETF_SNMP/SNMPv2-PDU.asn IETF_SNMP/SNMPv3MessageSyntax.asn \
       IETF_SNMP/USMSecurityParametersSyntax.asn -o _snmp

The modules are to be offered to |pycrate|_ upstream, after which this copy can
be dropped for ``pycrate_asn1dir``'s.

.. rubric:: Licences

The compiler's output carries no licence header, as ``pycrate_asn1dir``'s
modules carry none; |pycrate|_ licenses the files with one, under the LGPL v2.1
or later, and the output imports its runtime, ``pycrate_asn1rt``, as SNMPv1 does.

:rfc:`1901` carries no copyright notice. :rfc:`3412`, :rfc:`3414` and :rfc:`3416`
carry the notice below, which each source repeats, as it asks of a derivative
work:

   Copyright (C) The Internet Society (2002).  All Rights Reserved.

   This document and translations of it may be copied and furnished to
   others, and derivative works that comment on or otherwise explain it
   or assist in its implementation may be prepared, copied, published
   and distributed, in whole or in part, without restriction of any
   kind, provided that the above copyright notice and this paragraph are
   included on all such copies and derivative works.  However, this
   document itself may not be modified in any way, such as by removing
   the copyright notice or references to the Internet Society or other
   Internet organizations, except as needed for the purpose of
   developing Internet standards in which case the procedures for
   copyrights defined in the Internet Standards process must be
   followed, or as required to translate it into languages other than
   English.

   The limited permissions granted above are perpetual and will not be
   revoked by the Internet Society or its successors or assigns.

   This document and the information contained herein is provided on an
   "AS IS" basis and THE INTERNET SOCIETY AND THE INTERNET ENGINEERING
   TASK FORCE DISCLAIMS ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING
   BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION
   HEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF
   MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

The IETF Trust's Legal Provisions, section 4, also license an RFC's code
components, ASN.1 among them, under the Simplified BSD License, where the Trust
holds the rights to them.

.. versionadded:: 1.12.0

"""

__all__ = []  # type: list[str]
