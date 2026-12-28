// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.x509.OIDs;

/**
 * Xipki OIDs.
 *
 * @author Lijun Liao (xipki)
 */
public final class XipkiOIDs {

  /**
   * registered PEN for xipki.org: 45522
   */
  private static final Asn1Oid id_xipki = OIDs.initOid("1.3.6.1.4.1.45522", "id-pen-xipki");

  private static final Asn1Oid id_xipki_cmp = OIDs.initOid("1.3.6.1.4.1.45522.2", "id-xipki-cmp");

  // 1.3.6.1.4.1.45522.2.3 was id-xipki-cmp-kem-encapkey (removed): do not reuse.

  /**
   * InfoType of the CMP general message for the KEM challenge (kemc): the infoValue of the
   * request is an OCTET STRING with the DER-encoded SubjectPublicKeyInfo, that of the response
   * an OCTET STRING with the KEM challenge (application/kem-challenge+cbor).
   */
  public static final Asn1Oid id_xipki_cmp_kemc = OIDs.initOid(
      "1.3.6.1.4.1.45522.2.4", "id-xipki-cmp-kemc");

  private static final Asn1Oid id_xipki_alg = OIDs.initOid("1.3.6.1.4.1.45522.3", "id-xipki-alg");

  public static final Asn1Oid id_alg_dhPop_x25519 = OIDs.id_alg_dhPop_x25519;

  public static final Asn1Oid id_alg_dhPop_x448 = OIDs.id_alg_dhPop_x448;

  // 1.3.6.1.4.1.45522.3.3 was id-xipki-alg-KEM-HMAC-SHA256 (removed, replaced by the KEM
  // challenge kemc): do not reuse.

  public static final Asn1Oid id_alg_ECIES_hkdfsha256_aes256_gcm = OIDs.initOid(
      "1.3.6.1.4.1.45522.3.4", "idxipki-alg-ECIES_HKDFSHA512_AES256_GCM");

  /**
   * TODO: not registered; placeholder for TBD-KEMREF-OID (id-alg-kemKeyRef,
   * draft-ietf-ace-coap-est-oscore), replace once assigned. The subjectPublicKey of a PKCS#10
   * certification request with this algorithm is the keyId of a KEM challenge.
   */
  public static final Asn1Oid id_alg_kemKeyRef = OIDs.initOid(
      "1.3.6.1.4.1.45522.3.5", "id-xipki-alg-kemKeyRef");

  public static final Asn1Oid id_xipki_pkix = OIDs.initOid(
      "1.3.6.1.4.1.45522.4", "id-xipki-pkix");

  public static final Asn1Oid id_xipki_certtype_c509cert = OIDs.initOid(
      "1.3.6.1.4.1.45522.4.1", "id-xipki-certtype-c509cert");

}
