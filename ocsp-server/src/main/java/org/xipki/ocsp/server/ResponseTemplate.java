// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server;

import org.xipki.asn1.ocsp.CertHash;
import org.xipki.asn1.ocsp.CrlID;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.ocsp.server.type.ASN1Type;
import org.xipki.ocsp.server.type.ExtendedExtension;
import org.xipki.ocsp.server.type.Extension;
import org.xipki.ocsp.server.type.OID;
import org.xipki.ocsp.server.type.WritableOnlyExtension;
import org.xipki.pkix.cert.CrlReason;

import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * OCSP response template.
 *
 * @author Lijun Liao (xipki)
 */
class ResponseTemplate {

  private static final Map<HashAlgo, byte[]> extnCerthashPrefixMap = new HashMap<>();

  private static final byte[] extnInvalidityDate;

  private static final byte[] extnArchiveCutoff;

  private static final byte[] revokedInfoNoReasonPrefix = new byte[]{(byte) 0xA1, 0x11};

  private static final byte[] revokedInfoWithReasonPrefix = new byte[]{(byte) 0xA1, 0x16};

  private static final byte[] reasonPrefix = new byte[]{(byte) 0xa0, 0x03, 0x0a, 0x01};

  static {
    // CertHash
    for (HashAlgo h : HashAlgo.values()) {
      int hlen = h.length();

      AlgorithmIdentifier algId = h.algorithmIdentifier();
      CertHash certHash = new CertHash(algId, new byte[hlen]);
      org.xipki.asn1.x509.Extension extn =
          org.xipki.asn1.x509.Extension.ofCertHash(false, certHash);
      byte[] encoded = extn.getEncoded();
      byte[] prefix = Arrays.copyOf(encoded, encoded.length - hlen);
      extnCerthashPrefixMap.put(h, prefix);
    }

    Extension extension = new ExtendedExtension(OID.ID_INVALIDITY_DATE, false, new byte[17]);
    extnInvalidityDate = new byte[extension.encodedLength()];
    extension.write(extnInvalidityDate, 0);

    extension = new ExtendedExtension(OID.ID_PKIX_OCSP_ARCHIVE_CUTOFF, false, new byte[17]);
    extnArchiveCutoff = new byte[extension.encodedLength()];
    extension.write(extnArchiveCutoff, 0);
  } // method static

  public static WritableOnlyExtension getCertHashExtension(HashAlgo hashAlgo, byte[] certHash) {
    if (hashAlgo.length() != certHash.length) {
      throw new IllegalArgumentException("hashAlgo and certHash do not match");
    }

    byte[] encodedPrefix = extnCerthashPrefixMap.get(hashAlgo);
    byte[] rv = new byte[encodedPrefix.length + certHash.length];
    System.arraycopy(encodedPrefix, 0, rv, 0, encodedPrefix.length);
    System.arraycopy(certHash, 0, rv, encodedPrefix.length, certHash.length);

    return new WritableOnlyExtension(rv);
  } // method getCertHashExtension

  public static WritableOnlyExtension getInvalidityDateExtension(Instant invalidityDate) {
    int len = extnInvalidityDate.length;
    byte[] encoded = new byte[len];
    System.arraycopy(extnInvalidityDate, 0, encoded, 0, len - 17);
    ASN1Type.writeGeneralizedTime(invalidityDate, encoded, len - 17);
    return new WritableOnlyExtension(encoded);
  } // method getInvalidityDateExtension

  public static WritableOnlyExtension getArchiveOffExtension(Instant archiveCutoff) {
    int len = extnArchiveCutoff.length;
    byte[] encoded = new byte[len];
    System.arraycopy(extnArchiveCutoff, 0, encoded, 0, len - 17);
    ASN1Type.writeGeneralizedTime(archiveCutoff, encoded, len - 17);
    return new WritableOnlyExtension(encoded);
  } // method getArchiveOffExtension

  public static Extension getCrlIdExtension(CrlID crlId) {
    return new ExtendedExtension(OID.ID_PKIX_OCSP_CRL, false, crlId.getEncoded());
  }

  public static byte[] getEncodeRevokedInfo(CrlReason reason, Instant revocationTime) {
    byte[] encoded;
    if (reason == null) {
      encoded = new byte[19];
      System.arraycopy(revokedInfoNoReasonPrefix, 0, encoded, 0, 2);
      ASN1Type.writeGeneralizedTime(revocationTime, encoded, 2);
    } else {
      encoded = new byte[24];
      System.arraycopy(revokedInfoWithReasonPrefix, 0, encoded, 0, 2);
      ASN1Type.writeGeneralizedTime(revocationTime, encoded, 2);
      System.arraycopy(reasonPrefix, 0, encoded, 19, 4);
      encoded[23] = (byte) reason.code();
    }
    return encoded;
  } // method getEncodeRevokedInfo

}
