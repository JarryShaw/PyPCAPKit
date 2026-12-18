===========================================================================
:class:`~pcapkit.protocols.link.ppp.protocol.PPP` Vendor Crawlers
===========================================================================

.. module:: pcapkit.vendor.ppp

.. list-table::

   * - :class:`PPP_Protocol <pcapkit.vendor.ppp.protocol.Protocol>`
     - PPP DLL Protocol Numbers [*]_
   * - :class:`PPP_Code <pcapkit.vendor.ppp.code.Code>`
     - PPP LCP and IPCP Codes [*]_
   * - :class:`PPP_TNCPOption <pcapkit.vendor.ppp.tncp_option.TNCPOption>`
     - PPP TNCP Configuration Option Types [*]_
   * - :class:`PPP_ECPOption <pcapkit.vendor.ppp.ecp_option.ECPOption>`
     - PPP ECP Configuration Option Types [*]_
   * - :class:`PPP_CCPOption <pcapkit.vendor.ppp.ccp_option.CCPOption>`
     - PPP CCP Configuration Option Types [*]_
   * - :class:`PPP_SDCPOption <pcapkit.vendor.ppp.sdcp_option.SDCPOption>`
     - PPP SDCP Configuration Options [*]_
   * - :class:`PPP_ATCPOption <pcapkit.vendor.ppp.atcp_option.ATCPOption>`
     - PPP ATCP Configuration Option Types [*]_
   * - :class:`PPP_OSINLCPOption <pcapkit.vendor.ppp.osinlcp_option.OSINLCPOption>`
     - PPP OSINLCP Configuration Option Types [*]_
   * - :class:`PPP_BVCPOption <pcapkit.vendor.ppp.bvcp_option.BVCPOption>`
     - PPP Banyan Vines Configuration Option Types [*]_
   * - :class:`PPP_BCPOption <pcapkit.vendor.ppp.bcp_option.BCPOption>`
     - PPP Bridging Configuration Option Types [*]_
   * - :class:`PPP_IPXCPOption <pcapkit.vendor.ppp.ipxcp_option.IPXCPOption>`
     - PPP (IPXCP) Configuration Options [*]_
   * - :class:`PPP_NBFCPOption <pcapkit.vendor.ppp.nbfcp_option.NBFCPOption>`
     - NetBIOS Frames Control Protocol (NBFCP) Configuration Options [*]_
   * - :class:`PPP_BACPOption <pcapkit.vendor.ppp.bacp_option.BACPOption>`
     - PPP BACP Configuration Option Types [*]_
   * - :class:`PPP_BAPType <pcapkit.vendor.ppp.bap_type.BAPType>`
     - PPP BAP Datagram Types [*]_
   * - :class:`PPP_BAPResponseCode <pcapkit.vendor.ppp.bap_response_code.BAPResponseCode>`
     - PPP BAP Response Codes [*]_
   * - :class:`PPP_BAPOption <pcapkit.vendor.ppp.bap_option.BAPOption>`
     - PPP BAP Datagram Option Types [*]_
   * - :class:`PPP_PPPMuxCPOption <pcapkit.vendor.ppp.pppmuxcp_option.PPPMuxCPOption>`
     - PPP PPPMuxCP Configuration Option Types [*]_
   * - :class:`PPP_CBCPCode <pcapkit.vendor.ppp.cbcp_code.CBCPCode>`
     - PPP CBCP Codes [*]_
   * - :class:`PPP_CBCPOption <pcapkit.vendor.ppp.cbcp_option.CBCPOption>`
     - PPP CBCP Callback Configuration Option Types [*]_

.. note::

   The BACP, BAP, PPPMuxCP and CBCP crawlers do not crawl: they read a ``DATA``
   literal and define no ``LINK`` (:ref:`const-vendor-pairing`), as IANA keeps no
   registry of the values :rfc:`2125`, :rfc:`3153` and [MS-CBCP] define.

PPP DLL Protocol Numbers
========================

.. module:: pcapkit.vendor.ppp.protocol

Generates :class:`pcapkit.const.ppp.protocol.Protocol`.

.. autoclass:: pcapkit.vendor.ppp.protocol.Protocol
   :members: FLAG, LINK, PROTO_DEST
   :show-inheritance:

.. autofunction:: pcapkit.vendor.ppp.protocol.hexlify

PPP LCP and IPCP Codes
======================

.. module:: pcapkit.vendor.ppp.code

.. versionadded:: 1.12.0

Generates :class:`pcapkit.const.ppp.code.Code`.

.. autoclass:: pcapkit.vendor.ppp.code.Code
   :members: FLAG, LINK
   :show-inheritance:

PPP TNCP Configuration Option Types
===================================

.. module:: pcapkit.vendor.ppp.tncp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.tncp_option.TNCPOption`.

.. autoclass:: pcapkit.vendor.ppp.tncp_option.TNCPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP ECP Configuration Option Types
==================================

.. module:: pcapkit.vendor.ppp.ecp_option

.. versionadded:: 1.12.0

Generates :class:`pcapkit.const.ppp.ecp_option.ECPOption`.

.. autoclass:: pcapkit.vendor.ppp.ecp_option.ECPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP CCP Configuration Option Types
==================================

.. module:: pcapkit.vendor.ppp.ccp_option

.. versionadded:: 1.12.0

Generates :class:`pcapkit.const.ppp.ccp_option.CCPOption`.

.. autoclass:: pcapkit.vendor.ppp.ccp_option.CCPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP SDCP Configuration Options
==============================

.. module:: pcapkit.vendor.ppp.sdcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.sdcp_option.SDCPOption`.

.. autoclass:: pcapkit.vendor.ppp.sdcp_option.SDCPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP ATCP Configuration Option Types
===================================

.. module:: pcapkit.vendor.ppp.atcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.atcp_option.ATCPOption`.

.. autoclass:: pcapkit.vendor.ppp.atcp_option.ATCPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP OSINLCP Configuration Option Types
======================================

.. module:: pcapkit.vendor.ppp.osinlcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.osinlcp_option.OSINLCPOption`.

.. autoclass:: pcapkit.vendor.ppp.osinlcp_option.OSINLCPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP Banyan Vines Configuration Option Types
===========================================

.. module:: pcapkit.vendor.ppp.bvcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.bvcp_option.BVCPOption`.

.. autoclass:: pcapkit.vendor.ppp.bvcp_option.BVCPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP Bridging Configuration Option Types
=======================================

.. module:: pcapkit.vendor.ppp.bcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.bcp_option.BCPOption`.

.. autoclass:: pcapkit.vendor.ppp.bcp_option.BCPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP (IPXCP) Configuration Options
=================================

.. module:: pcapkit.vendor.ppp.ipxcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.ipxcp_option.IPXCPOption`.

.. autoclass:: pcapkit.vendor.ppp.ipxcp_option.IPXCPOption
   :members: FLAG, LINK
   :show-inheritance:

NetBIOS Frames Control Protocol (NBFCP) Configuration Options
=============================================================

.. module:: pcapkit.vendor.ppp.nbfcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.nbfcp_option.NBFCPOption`.

.. autoclass:: pcapkit.vendor.ppp.nbfcp_option.NBFCPOption
   :members: FLAG, LINK
   :show-inheritance:

PPP BACP Configuration Option Types
===================================

.. module:: pcapkit.vendor.ppp.bacp_option

.. versionadded:: 1.12.0

Generates :class:`pcapkit.const.ppp.bacp_option.BACPOption`.

.. autoclass:: pcapkit.vendor.ppp.bacp_option.BACPOption
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ppp.bacp_option.DATA
   :no-value:

PPP BAP Datagram Types
======================

.. module:: pcapkit.vendor.ppp.bap_type

.. versionadded:: 1.12.0

Generates :class:`pcapkit.const.ppp.bap_type.BAPType`.

.. autoclass:: pcapkit.vendor.ppp.bap_type.BAPType
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ppp.bap_type.DATA
   :no-value:

PPP BAP Response Codes
======================

.. module:: pcapkit.vendor.ppp.bap_response_code

.. versionadded:: 1.12.0

Generates :class:`pcapkit.const.ppp.bap_response_code.BAPResponseCode`.

.. autoclass:: pcapkit.vendor.ppp.bap_response_code.BAPResponseCode
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ppp.bap_response_code.DATA
   :no-value:

PPP BAP Datagram Option Types
=============================

.. module:: pcapkit.vendor.ppp.bap_option

.. versionadded:: 1.12.0

Generates :class:`pcapkit.const.ppp.bap_option.BAPOption`.

.. autoclass:: pcapkit.vendor.ppp.bap_option.BAPOption
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ppp.bap_option.DATA
   :no-value:

PPP PPPMuxCP Configuration Option Types
=======================================

.. module:: pcapkit.vendor.ppp.pppmuxcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.pppmuxcp_option.PPPMuxCPOption`.

.. autoclass:: pcapkit.vendor.ppp.pppmuxcp_option.PPPMuxCPOption
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ppp.pppmuxcp_option.DATA
   :no-value:

PPP CBCP Codes
==============

.. module:: pcapkit.vendor.ppp.cbcp_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.cbcp_code.CBCPCode`.

.. autoclass:: pcapkit.vendor.ppp.cbcp_code.CBCPCode
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ppp.cbcp_code.DATA
   :no-value:

PPP CBCP Callback Configuration Option Types
============================================

.. module:: pcapkit.vendor.ppp.cbcp_option

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.ppp.cbcp_option.CBCPOption`.

.. autoclass:: pcapkit.vendor.ppp.cbcp_option.CBCPOption
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.ppp.cbcp_option.DATA
   :no-value:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-2
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-3
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-5
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-6
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-7
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-8
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-13
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-14
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-15
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-16
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-19
.. [*] https://www.iana.org/assignments/ppp-numbers/ppp-numbers.xhtml#ppp-numbers-22
.. [*] https://www.rfc-editor.org/rfc/rfc2125#section-4
.. [*] https://www.rfc-editor.org/rfc/rfc2125#section-5.5
.. [*] https://www.rfc-editor.org/rfc/rfc2125#section-5.5
.. [*] https://www.rfc-editor.org/rfc/rfc2125#section-6
.. [*] https://www.rfc-editor.org/rfc/rfc3153#section-2
.. [*] https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cbcp/dee5fb0a-c9a1-4a76-92cd-916b525e11bb
.. [*] https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cbcp/2de88559-57b7-4ec2-8127-6334aea8d106
