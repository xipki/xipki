// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.x509.OIDs;

/**
 * OIDs used for this module.
 * @author Lijun Liao (xipki)
 */
public final class CryptoOIDs {

  /**  1.2.840.113549.2.7 */
  public static final Asn1Oid id_hmacWithSHA1 = OIDs.id_hmacWithSHA1;

  /** PKCS#1: 1.2.840.113549.1.1.8 */
  public static final Asn1Oid id_mgf1 = OIDs.id_mgf1;

  /** PKCS#1: 1.2.840.113549.1.1.9 */
  public static final Asn1Oid id_pSpecified = OIDs.id_pSpecified;

  /** OID: 1.3.14.3.2.26 */
  public static final Asn1Oid id_sha1 = OIDs.id_sha1;

}
