# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.ppp.protocol.PPP` Vendor Crawlers
=======================================================================

.. module:: pcapkit.vendor.ppp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.link.ppp.protocol.PPP` implementations. Available
enumerations include:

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

"""

from pcapkit.vendor.ppp.atcp_option import ATCPOption as PPP_ATCPOption
from pcapkit.vendor.ppp.bacp_option import BACPOption as PPP_BACPOption
from pcapkit.vendor.ppp.bap_option import BAPOption as PPP_BAPOption
from pcapkit.vendor.ppp.bap_response_code import BAPResponseCode as PPP_BAPResponseCode
from pcapkit.vendor.ppp.bap_type import BAPType as PPP_BAPType
from pcapkit.vendor.ppp.bcp_option import BCPOption as PPP_BCPOption
from pcapkit.vendor.ppp.bvcp_option import BVCPOption as PPP_BVCPOption
from pcapkit.vendor.ppp.cbcp_code import CBCPCode as PPP_CBCPCode
from pcapkit.vendor.ppp.cbcp_option import CBCPOption as PPP_CBCPOption
from pcapkit.vendor.ppp.ccp_option import CCPOption as PPP_CCPOption
from pcapkit.vendor.ppp.code import Code as PPP_Code
from pcapkit.vendor.ppp.ecp_option import ECPOption as PPP_ECPOption
from pcapkit.vendor.ppp.ipxcp_option import IPXCPOption as PPP_IPXCPOption
from pcapkit.vendor.ppp.nbfcp_option import NBFCPOption as PPP_NBFCPOption
from pcapkit.vendor.ppp.osinlcp_option import OSINLCPOption as PPP_OSINLCPOption
from pcapkit.vendor.ppp.pppmuxcp_option import PPPMuxCPOption as PPP_PPPMuxCPOption
from pcapkit.vendor.ppp.protocol import Protocol as PPP_Protocol
from pcapkit.vendor.ppp.sdcp_option import SDCPOption as PPP_SDCPOption
from pcapkit.vendor.ppp.tncp_option import TNCPOption as PPP_TNCPOption

__all__ = ['PPP_Protocol', 'PPP_Code', 'PPP_TNCPOption', 'PPP_ECPOption', 'PPP_CCPOption',
           'PPP_SDCPOption', 'PPP_ATCPOption', 'PPP_OSINLCPOption', 'PPP_BVCPOption',
           'PPP_BCPOption', 'PPP_IPXCPOption', 'PPP_NBFCPOption', 'PPP_BACPOption',
           'PPP_BAPType', 'PPP_BAPResponseCode', 'PPP_BAPOption', 'PPP_PPPMuxCPOption',
           'PPP_CBCPCode', 'PPP_CBCPOption']
