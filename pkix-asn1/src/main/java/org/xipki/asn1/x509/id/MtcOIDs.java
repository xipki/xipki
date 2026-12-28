// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.x509.OIDs;

/**
 * @author Lijun Liao (xipki)
 */
public class MtcOIDs {

  private MtcOIDs() {
  }

  /**
   * id-alg-mtcProof OBJECT IDENTIFIER ::= {
   *     iso(1) identified-organization(3) dod(6) internet(1) security(5)
   *     mechanisms(5) pkix(7) algorithms(6) 67 }
   */
  public static final Asn1Oid id_alg_mtcProof = OIDs.initOid(
      "1.3.6.1.5.5.7.6.67", "id-alg-mtcProof");

  /**
   * id-pe-mtcCertificationAuthority-SHA256 OBJECT IDENTIFIER ::= {
   *     iso(1) identified-organization(3) dod(6) internet(1) security(5)
   *     mechanisms(5) pkix(7) pe(1) 38 }
   */
  public static final Asn1Oid id_pe_mtcCertificationAuthority_SHA256 = OIDs.initOid(
      "1.3.6.1.5.5.7.1.38", "id-pe-mtcCertificationAuthority_SHA256");

  /**
   * C2SP mtc-tlog, extension of the certificate of a Merkle Tree CA with the value
   * <pre>
   * id-mtcTlogPrefixURLs OBJECT IDENTIFIER ::= {
   *     iso(1) org(3) dod(6) internet(1) private(4) enterprise(1) C2SP(64829)
   *     mtc-tlog(2) 2 }
   *
   * MTCTlogPrefixURLs ::= SEQUENCE SIZE (1..MAX) OF IA5String
   * </pre>
   */
  public static final Asn1Oid id_mtcTlogPrefixURLs = OIDs.initOid(
      "1.3.6.1.4.1.64829.2.2", "id-mtcTlogPrefixURLs");

}
