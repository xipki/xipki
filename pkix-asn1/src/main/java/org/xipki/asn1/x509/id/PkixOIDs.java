// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509.id;

import org.xipki.codec.x509.OIDs;

/**
 * Initializes the OID classes of this package, so that the names of their OIDs are registered
 * in {@link OIDs}. {@link OIDs} loads this class by name when a name is looked up the first
 * time.
 *
 * @author Lijun Liao (xipki)
 */
public final class PkixOIDs {

  static {
    // access one constant of each class to initialize it.
    AlgorithmOIDs.id_alg_unsigned.getId();
    AttributeOIDs.country.getId();
    BsiOIDs.ecdsa_plain_SHA1.getId();
    CertPolicyOIDs.id_anyPolicy.getId();
    CmpOIDs.passwordBasedMac.getId();
    CmsOIDs.data.getId();
    CryptoOIDs.id_hmacWithSHA1.getId();
    CurveOIDs.id_X25519.getId();
    DiceOIDs.tcg_dice.getId();
    EtsiQcOIDs.id_etsi_qcs_QcCompliance.getId();
    ExtensionOIDs.subjectDirectoryAttributes.getId();
    GmOIDs.sm4_ecb.getId();
    IanaOIDs.directory.getId();
    IsoIecOIDs.ripemd160.getId();
    KeyPurposeOIDs.anyExtendedKeyUsage.getId();
    MatterOIDs.csa_root.getId();
    MiscOIDs.oqs_falcon_512.getId();
    MrtdOIDs.id_icao_mrtd_security_extensions_nameChange.getId();
    MtcOIDs.id_alg_mtcProof.getId();
    NistOIDs.id_sha256.getId();
    NttOIDs.id_camellia128_cbc.getId();
    OcspOIDs.id_pkix_ocsp.getId();
    OiwOIDs.md5WithRSA.getId();
    PkcsOIDs.id_rsaEncryption.getId();
    PolicyQualifierOIDs.id_qt_cps.getId();
    QCStatementOIDs.id_qcs_pkixQCSyntax_v1.getId();
    SecOIDs.dhSinglePass_stdDH_sha224kdf_scheme.getId();
    SpdmOIDs.id_DMTF_device_info.getId();
    TcgOIDs.tcg_ca.getId();
    TeleTrustOIDs.ripemd160.getId();
    X509OIDs.attributeType.getId();
    X9OIDs.id_fieldType.getId();
    XipkiOIDs.id_xipki_cmp_kemc.getId();
  }

  private PkixOIDs() {
  }

  /**
   * Initializes all OID classes of this package. Calling it is optional: {@link OIDs} loads
   * this class when needed.
   */
  public static void init() {
  }

}
