// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.x509.OIDs;

/**
 * @author Lijun Liao (xipki)
 */
public final class NistOIDs {

  private NistOIDs() {
  }

  public static final Asn1Oid id_sha256 = OIDs.id_sha256;

  public static final Asn1Oid id_sha384 = OIDs.id_sha384;

  public static final Asn1Oid id_sha512 = OIDs.id_sha512;

  public static final Asn1Oid id_sha224 = OIDs.id_sha224;

  public static final Asn1Oid id_sha512_224 = OIDs.id_sha512_224;

  public static final Asn1Oid id_sha512_256 = OIDs.id_sha512_256;

  public static final Asn1Oid id_sha3_224 = OIDs.id_sha3_224;

  public static final Asn1Oid id_sha3_256 = OIDs.id_sha3_256;

  public static final Asn1Oid id_sha3_384 = OIDs.id_sha3_384;

  public static final Asn1Oid id_sha3_512 = OIDs.id_sha3_512;

  public static final Asn1Oid id_shake128 = OIDs.id_shake128;

  public static final Asn1Oid id_shake256 = OIDs.id_shake256;

  public static final Asn1Oid id_hmacWithSHA3_224 = OIDs.id_hmacWithSHA3_224;

  public static final Asn1Oid id_hmacWithSHA3_256 = OIDs.id_hmacWithSHA3_256;

  public static final Asn1Oid id_hmacWithSHA3_384 = OIDs.id_hmacWithSHA3_384;

  public static final Asn1Oid id_hmacWithSHA3_512 = OIDs.id_hmacWithSHA3_512;

  public static final Asn1Oid id_shake128_len = OIDs.initOid(
      "2.16.840.1.101.3.4.2.17", "id-shake128-len");

  public static final Asn1Oid id_shake256_len = OIDs.initOid(
      "2.16.840.1.101.3.4.2.18", "id-shake256-len");

  public static final Asn1Oid id_KmacWithSHAKE128 = OIDs.initOid(
      "2.16.840.1.101.3.4.2.19", "id-KmacWithSHAKE128");

  public static final Asn1Oid id_KmacWithSHAKE256 = OIDs.initOid(
      "2.16.840.1.101.3.4.2.20", "id-KmacWithSHAKE256");

  public static final Asn1Oid id_Kmac128 = OIDs.initOid("2.16.840.1.101.3.4.2.21", "id-Kmac128");

  public static final Asn1Oid id_Kmac256 = OIDs.initOid("2.16.840.1.101.3.4.2.22", "id-Kmac256");

  public static final Asn1Oid aes = OIDs.initOid("2.16.840.1.101.3.4.1", "aes");

  public static final Asn1Oid id_aes128_ECB = OIDs.id_aes128_ECB;

  public static final Asn1Oid id_aes128_CBC = OIDs.id_aes128_CBC;

  public static final Asn1Oid id_aes128_OFB = OIDs.initOid(
      "2.16.840.1.101.3.4.1.3", "id-aes128-OFB");

  public static final Asn1Oid id_aes128_CFB = OIDs.initOid(
      "2.16.840.1.101.3.4.1.4", "id-aes128-CFB");

  public static final Asn1Oid id_aes128_wrap = OIDs.id_aes128_wrap;

  public static final Asn1Oid id_aes128_GCM = OIDs.id_aes128_GCM;

  public static final Asn1Oid id_aes128_CCM = OIDs.initOid(
      "2.16.840.1.101.3.4.1.7", "id-aes128-CCM");

  public static final Asn1Oid id_aes128_wrap_pad = OIDs.id_aes128_wrap_pad;

  public static final Asn1Oid AES128_GMAC = OIDs.AES128_GMAC;

  public static final Asn1Oid id_aes192_ECB = OIDs.id_aes192_ECB;

  public static final Asn1Oid id_aes192_CBC = OIDs.id_aes192_CBC;

  public static final Asn1Oid id_aes192_OFB = OIDs.initOid(
      "2.16.840.1.101.3.4.1.23", "id-aes192-OFB");

  public static final Asn1Oid id_aes192_CFB = OIDs.initOid(
      "2.16.840.1.101.3.4.1.24", "id-aes192-CFB");

  public static final Asn1Oid id_aes192_wrap = OIDs.id_aes192_wrap;

  public static final Asn1Oid id_aes192_GCM = OIDs.id_aes192_GCM;

  public static final Asn1Oid id_aes192_CCM = OIDs.initOid(
      "2.16.840.1.101.3.4.1.27", "id-aes192-CCM");

  public static final Asn1Oid id_aes192_wrap_pad = OIDs.id_aes192_wrap_pad;

  public static final Asn1Oid AES192_GMAC = OIDs.AES192_GMAC;

  public static final Asn1Oid id_aes256_ECB = OIDs.id_aes256_ECB;

  public static final Asn1Oid id_aes256_CBC = OIDs.id_aes256_CBC;

  public static final Asn1Oid id_aes256_OFB = OIDs.initOid(
      "2.16.840.1.101.3.4.1.43", "id-aes256-OFB");

  public static final Asn1Oid id_aes256_CFB = OIDs.initOid(
      "2.16.840.1.101.3.4.1.44", "id-aes256-CFB");

  public static final Asn1Oid id_aes256_wrap = OIDs.id_aes256_wrap;

  public static final Asn1Oid id_aes256_GCM = OIDs.id_aes256_GCM;

  public static final Asn1Oid id_aes256_CCM = OIDs.initOid(
      "2.16.840.1.101.3.4.1.47", "id-aes256-CCM");

  public static final Asn1Oid id_aes256_wrap_pad = OIDs.id_aes256_wrap_pad;

  public static final Asn1Oid AES256_GMAC = OIDs.AES256_GMAC;

  public static final Asn1Oid dsa_with_sha224 = OIDs.initOid(
      "2.16.840.1.101.3.4.3.1", "dsa-with-sha224");

  public static final Asn1Oid dsa_with_sha256 = OIDs.initOid(
      "2.16.840.1.101.3.4.3.2", "dsa-with-sha256");

  public static final Asn1Oid dsa_with_sha384 = OIDs.initOid(
      "2.16.840.1.101.3.4.3.3", "dsa-with-sha384");

  public static final Asn1Oid dsa_with_sha512 = OIDs.initOid(
      "2.16.840.1.101.3.4.3.4", "dsa-with-sha512");

  public static final Asn1Oid id_dsa_with_sha3_224 = OIDs.initOid(
      "2.16.840.1.101.3.4.3.5", "id-dsa-with-sha3-224");

  public static final Asn1Oid id_dsa_with_sha3_256 = OIDs.initOid(
      "2.16.840.1.101.3.4.3.6", "id-dsa-with-sha3-256");

  public static final Asn1Oid id_dsa_with_sha3_384 = OIDs.initOid(
      "2.16.840.1.101.3.4.3.7", "id-dsa-with-sha3-384");

  public static final Asn1Oid id_dsa_with_sha3_512 = OIDs.initOid(
      "2.16.840.1.101.3.4.3.8", "id-dsa-with-sha3-512");

  public static final Asn1Oid id_ecdsa_with_sha3_224 = OIDs.id_ecdsa_with_sha3_224;

  public static final Asn1Oid id_ecdsa_with_sha3_256 = OIDs.id_ecdsa_with_sha3_256;

  public static final Asn1Oid id_ecdsa_with_sha3_384 = OIDs.id_ecdsa_with_sha3_384;

  public static final Asn1Oid id_ecdsa_with_sha3_512 = OIDs.id_ecdsa_with_sha3_512;

  public static final Asn1Oid id_rsassa_pkcs1_v1_5_with_sha3_224 =
      OIDs.id_rsassa_pkcs1_v1_5_with_sha3_224;

  public static final Asn1Oid id_rsassa_pkcs1_v1_5_with_sha3_256 =
      OIDs.id_rsassa_pkcs1_v1_5_with_sha3_256;

  public static final Asn1Oid id_rsassa_pkcs1_v1_5_with_sha3_384 =
      OIDs.id_rsassa_pkcs1_v1_5_with_sha3_384;

  public static final Asn1Oid id_rsassa_pkcs1_v1_5_with_sha3_512 =
      OIDs.id_rsassa_pkcs1_v1_5_with_sha3_512;

  public static final Asn1Oid id_ml_dsa_44 = OIDs.id_ml_dsa_44;

  public static final Asn1Oid id_ml_dsa_65 = OIDs.id_ml_dsa_65;

  public static final Asn1Oid id_ml_dsa_87 = OIDs.id_ml_dsa_87;

  public static final Asn1Oid id_hash_ml_dsa_44_with_sha512 = OIDs.id_hash_ml_dsa_44_with_sha512;

  public static final Asn1Oid id_hash_ml_dsa_65_with_sha512 = OIDs.id_hash_ml_dsa_65_with_sha512;

  public static final Asn1Oid id_hash_ml_dsa_87_with_sha512 = OIDs.id_hash_ml_dsa_87_with_sha512;

  public static final Asn1Oid id_slh_dsa_sha2_128s = OIDs.id_slh_dsa_sha2_128s;

  public static final Asn1Oid id_slh_dsa_sha2_128f = OIDs.id_slh_dsa_sha2_128f;

  public static final Asn1Oid id_slh_dsa_sha2_192s = OIDs.id_slh_dsa_sha2_192s;

  public static final Asn1Oid id_slh_dsa_sha2_192f = OIDs.id_slh_dsa_sha2_192f;

  public static final Asn1Oid id_slh_dsa_sha2_256s = OIDs.id_slh_dsa_sha2_256s;

  public static final Asn1Oid id_slh_dsa_sha2_256f = OIDs.id_slh_dsa_sha2_256f;

  public static final Asn1Oid id_slh_dsa_shake_128s = OIDs.id_slh_dsa_shake_128s;

  public static final Asn1Oid id_slh_dsa_shake_128f = OIDs.id_slh_dsa_shake_128f;

  public static final Asn1Oid id_slh_dsa_shake_192s = OIDs.id_slh_dsa_shake_192s;

  public static final Asn1Oid id_slh_dsa_shake_192f = OIDs.id_slh_dsa_shake_192f;

  public static final Asn1Oid id_slh_dsa_shake_256s = OIDs.id_slh_dsa_shake_256s;

  public static final Asn1Oid id_slh_dsa_shake_256f = OIDs.id_slh_dsa_shake_256f;

  public static final Asn1Oid id_hash_slh_dsa_sha2_128s_with_sha256 =
      OIDs.id_hash_slh_dsa_sha2_128s_with_sha256;

  public static final Asn1Oid id_hash_slh_dsa_sha2_128f_with_sha256 =
      OIDs.id_hash_slh_dsa_sha2_128f_with_sha256;

  public static final Asn1Oid id_hash_slh_dsa_sha2_192s_with_sha512 =
      OIDs.id_hash_slh_dsa_sha2_192s_with_sha512;

  public static final Asn1Oid id_hash_slh_dsa_sha2_192f_with_sha512 =
      OIDs.id_hash_slh_dsa_sha2_192f_with_sha512;

  public static final Asn1Oid id_hash_slh_dsa_sha2_256s_with_sha512 =
      OIDs.id_hash_slh_dsa_sha2_256s_with_sha512;

  public static final Asn1Oid id_hash_slh_dsa_sha2_256f_with_sha512 =
      OIDs.id_hash_slh_dsa_sha2_256f_with_sha512;

  public static final Asn1Oid id_hash_slh_dsa_shake_128s_with_shake128 =
      OIDs.id_hash_slh_dsa_shake_128s_with_shake128;

  public static final Asn1Oid id_hash_slh_dsa_shake_128f_with_shake128 =
      OIDs.id_hash_slh_dsa_shake_128f_with_shake128;

  public static final Asn1Oid id_hash_slh_dsa_shake_192s_with_shake256 =
      OIDs.id_hash_slh_dsa_shake_192s_with_shake256;

  public static final Asn1Oid id_hash_slh_dsa_shake_192f_with_shake256 =
      OIDs.id_hash_slh_dsa_shake_192f_with_shake256;

  public static final Asn1Oid id_hash_slh_dsa_shake_256s_with_shake256 =
      OIDs.id_hash_slh_dsa_shake_256s_with_shake256;

  public static final Asn1Oid id_hash_slh_dsa_shake_256f_with_shake256 =
      OIDs.id_hash_slh_dsa_shake_256f_with_shake256;

  public static final Asn1Oid id_ml_kem_512 = OIDs.id_ml_kem_512;

  public static final Asn1Oid id_ml_kem_768 = OIDs.id_ml_kem_768;

  public static final Asn1Oid id_ml_kem_1024 = OIDs.id_ml_kem_1024;

}
