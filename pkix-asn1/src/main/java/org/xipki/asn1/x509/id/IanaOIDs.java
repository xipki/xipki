// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.x509.OIDs;

/**
 * @author Lijun Liao (xipki)
 */
public final class IanaOIDs {

  private IanaOIDs() {
  }

  public static final Asn1Oid directory = OIDs.initOid("1.3.6.1.1", "directory");

  public static final Asn1Oid mgmt = OIDs.initOid("1.3.6.1.2", "mgmt");

  public static final Asn1Oid experimental = OIDs.initOid("1.3.6.1.3", "experimental");

  public static final Asn1Oid _private = OIDs.initOid("1.3.6.1.4", "-private");

  public static final Asn1Oid security = OIDs.initOid("1.3.6.1.5", "security");

  public static final Asn1Oid SNMPv2 = OIDs.initOid("1.3.6.1.6", "SNMPv2");

  public static final Asn1Oid mail = OIDs.initOid("1.3.6.1.7", "mail");

  public static final Asn1Oid security_mechanisms = OIDs.initOid(
      "1.3.6.1.5.5", "security-mechanisms");

  public static final Asn1Oid security_nametypes = OIDs.initOid(
      "1.3.6.1.5.6", "security-nametypes");

  public static final Asn1Oid isakmpOakley = OIDs.initOid("1.3.6.1.5.5.8.1", "isakmpOakley");

  public static final Asn1Oid hmacMD5 = OIDs.initOid("1.3.6.1.5.5.8.1.1", "hmacMD5");

  public static final Asn1Oid hmacSHA1 = OIDs.hmacSHA1;

  public static final Asn1Oid hmacTIGER = OIDs.initOid("1.3.6.1.5.5.8.1.3", "hmacTIGER");

  public static final Asn1Oid hmacRIPEMD160 = OIDs.initOid("1.3.6.1.5.5.8.1.4", "hmacRIPEMD160");

  public static final Asn1Oid id_RSASSA_PSS_SHAKE128 = OIDs.id_RSASSA_PSS_SHAKE128;

  public static final Asn1Oid id_RSASSA_PSS_SHAKE256 = OIDs.id_RSASSA_PSS_SHAKE256;

  public static final Asn1Oid id_ecdsa_with_shake128 = OIDs.id_ecdsa_with_shake128;

  public static final Asn1Oid id_ecdsa_with_shake256 = OIDs.id_ecdsa_with_shake256;

  public static final Asn1Oid id_alg_unsigned = OIDs.id_alg_unsigned;

  public static final Asn1Oid id_MLDSA44_RSA2048_PSS_SHA256 = OIDs.id_MLDSA44_RSA2048_PSS_SHA256;

  public static final Asn1Oid id_MLDSA44_RSA2048_PKCS15_SHA256 =
      OIDs.id_MLDSA44_RSA2048_PKCS15_SHA256;

  public static final Asn1Oid id_MLDSA44_Ed25519_SHA512 = OIDs.id_MLDSA44_Ed25519_SHA512;

  public static final Asn1Oid id_MLDSA44_ECDSA_P256_SHA256 = OIDs.id_MLDSA44_ECDSA_P256_SHA256;

  public static final Asn1Oid id_MLDSA65_RSA3072_PSS_SHA512 = OIDs.id_MLDSA65_RSA3072_PSS_SHA512;

  public static final Asn1Oid id_MLDSA65_RSA3072_PKCS15_SHA512 =
      OIDs.id_MLDSA65_RSA3072_PKCS15_SHA512;

  public static final Asn1Oid id_MLDSA65_RSA4096_PSS_SHA512 = OIDs.id_MLDSA65_RSA4096_PSS_SHA512;

  public static final Asn1Oid id_MLDSA65_RSA4096_PKCS15_SHA512 =
      OIDs.id_MLDSA65_RSA4096_PKCS15_SHA512;

  public static final Asn1Oid id_MLDSA65_ECDSA_P256_SHA512 = OIDs.id_MLDSA65_ECDSA_P256_SHA512;

  public static final Asn1Oid id_MLDSA65_ECDSA_P384_SHA512 = OIDs.id_MLDSA65_ECDSA_P384_SHA512;

  public static final Asn1Oid id_MLDSA65_ECDSA_brainpoolP256r1_SHA512 =
      OIDs.id_MLDSA65_ECDSA_brainpoolP256r1_SHA512;

  public static final Asn1Oid id_MLDSA65_Ed25519_SHA512 = OIDs.id_MLDSA65_Ed25519_SHA512;

  public static final Asn1Oid id_MLDSA87_ECDSA_P384_SHA512 = OIDs.id_MLDSA87_ECDSA_P384_SHA512;

  public static final Asn1Oid id_MLDSA87_ECDSA_brainpoolP384r1_SHA512 =
      OIDs.id_MLDSA87_ECDSA_brainpoolP384r1_SHA512;

  public static final Asn1Oid id_MLDSA87_Ed448_SHAKE256 = OIDs.id_MLDSA87_Ed448_SHAKE256;

  public static final Asn1Oid id_MLDSA87_RSA3072_PSS_SHA512 = OIDs.id_MLDSA87_RSA3072_PSS_SHA512;

  public static final Asn1Oid id_MLDSA87_RSA4096_PSS_SHA512 = OIDs.id_MLDSA87_RSA4096_PSS_SHA512;

  public static final Asn1Oid id_MLDSA87_ECDSA_P521_SHA512 = OIDs.id_MLDSA87_ECDSA_P521_SHA512;

  public static final Asn1Oid id_MLKEM768_RSA2048_SHA3_256 = OIDs.id_MLKEM768_RSA2048_SHA3_256;

  public static final Asn1Oid id_MLKEM768_RSA3072_SHA3_256 = OIDs.id_MLKEM768_RSA3072_SHA3_256;

  public static final Asn1Oid id_MLKEM768_RSA4096_SHA3_256 = OIDs.id_MLKEM768_RSA4096_SHA3_256;

  public static final Asn1Oid id_MLKEM768_X25519_SHA3_256 = OIDs.id_MLKEM768_X25519_SHA3_256;

  public static final Asn1Oid id_MLKEM768_ECDH_P256_SHA3_256 = OIDs.id_MLKEM768_ECDH_P256_SHA3_256;

  public static final Asn1Oid id_MLKEM768_ECDH_P384_SHA3_256 = OIDs.id_MLKEM768_ECDH_P384_SHA3_256;

  public static final Asn1Oid id_MLKEM768_ECDH_brainpoolP256r1_SHA3_256 =
      OIDs.id_MLKEM768_ECDH_brainpoolP256r1_SHA3_256;

  public static final Asn1Oid id_MLKEM1024_RSA3072_SHA3_256 = OIDs.id_MLKEM1024_RSA3072_SHA3_256;

  public static final Asn1Oid id_MLKEM1024_ECDH_P384_SHA3_256 =
      OIDs.id_MLKEM1024_ECDH_P384_SHA3_256;

  public static final Asn1Oid id_MLKEM1024_ECDH_brainpoolP384r1_SHA3_256 =
      OIDs.id_MLKEM1024_ECDH_brainpoolP384r1_SHA3_256;

  public static final Asn1Oid id_MLKEM1024_X448_SHA3_256 = OIDs.id_MLKEM1024_X448_SHA3_256;

  public static final Asn1Oid id_MLKEM1024_ECDH_P521_SHA3_256 =
      OIDs.id_MLKEM1024_ECDH_P521_SHA3_256;

}
