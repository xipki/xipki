// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.codec.asn1.Asn1Encoding;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.ocsp.api.C509RequestIssuer;
import org.xipki.ocsp.api.RequestIssuer;
import org.xipki.ocsp.api.X509RequestIssuer;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.misc.CompareUtil;

import java.security.cert.CertificateEncodingException;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/**
 * Hash values which identify an issuer in an OCSP request.
 *
 * @author Lijun Liao (xipki)
 */
class IssuerHashes {

  private static final Logger LOG = LoggerFactory.getLogger(IssuerHashes.class);

  /** Name and key, for X.509 requests. Empty if the certificate is not an X.509 certificate. */
  private final Map<HashAlgo, byte[]> nameAndKeyHashes;

  /** Certificate, for C509 requests. */
  private final Map<HashAlgo, byte[]> certHashes;

  IssuerHashes(CertVariant cert) throws CertificateEncodingException {
    byte[] encodedCert = cert.getEncoded();
    this.nameAndKeyHashes = cert.hasX509() ? hashNameAndKey(encodedCert) : Collections.emptyMap();
    this.certHashes = hashCert(encodedCert);
  }

  /**
   * Whether the issuer in the request is this one. An issuer with a C509 certificate never
   * matches an X.509 request.
   */
  boolean match(RequestIssuer reqIssuer) {
    if (reqIssuer instanceof X509RequestIssuer) {
      X509RequestIssuer issuer = (X509RequestIssuer) reqIssuer;
      byte[] hash = nameAndKeyHashes.get(issuer.hashAlgorithm());
      return hash != null && CompareUtil.areEqual(hash, 0, issuer.data(),
          issuer.nameHashFrom(), hash.length);
    } else {
      // the HashedId consists of the leading bytes of the hash value of the certificate
      C509RequestIssuer issuer = (C509RequestIssuer) reqIssuer;
      byte[] hash = certHashes.get(issuer.hashAlgorithm());
      return hash != null && issuer.issuerHash().length() <= hash.length
          && issuer.issuerHash().match(hash);
    }
  }

  /** Whether the two issuers cannot be distinguished by the requests. */
  boolean conflicts(IssuerHashes other) {
    return overlap(nameAndKeyHashes, other.nameAndKeyHashes)
        || overlap(certHashes, other.certHashes);
  }

  private static boolean overlap(Map<HashAlgo, byte[]> a, Map<HashAlgo, byte[]> b) {
    byte[] hash = a.get(HashAlgo.SHA1);
    return hash != null && Arrays.equals(hash, b.get(HashAlgo.SHA1));
  }

  private static Map<HashAlgo, byte[]> hashCert(byte[] encodedCert) {
    Map<HashAlgo, byte[]> hashes = new EnumMap<>(HashAlgo.class);
    for (HashAlgo ha : HashAlgo.values()) {
      try {
        hashes.put(ha, ha.hash(encodedCert));
      } catch (Exception e) {
        LOG.warn("could not compute hash of {}", ha, e);
      }
    }
    return hashes;
  }

  private static Map<HashAlgo, byte[]> hashNameAndKey(byte[] encodedCert)
      throws CertificateEncodingException {
    byte[] encodedName;
    byte[] encodedKey;
    try {
      X509Certificate bcCert = X509Certificate.fromEncoded(encodedCert);
      encodedName = bcCert.getSubject().getEncoded(Asn1Encoding.DER);
      encodedKey  = bcCert.getSubjectPublicKeyInfo().subjectPublicKey();
    } catch (IllegalArgumentException | CodecException ex) {
      throw new CertificateEncodingException(ex.getMessage(), ex);
    }

    Map<HashAlgo, byte[]> hashes = new EnumMap<>(HashAlgo.class);
    for (HashAlgo ha : HashAlgo.values()) {
      try {
        int hlen = ha.length();
        byte[] nameAndKeyHash = new byte[(2 + hlen) << 1];
        int offset = 0;
        nameAndKeyHash[offset++] = 0x04;
        nameAndKeyHash[offset++] = (byte) hlen;
        System.arraycopy(ha.hash(encodedName), 0, nameAndKeyHash, offset, hlen);
        offset += hlen;

        nameAndKeyHash[offset++] = 0x04;
        nameAndKeyHash[offset++] = (byte) hlen;
        System.arraycopy(ha.hash(encodedKey), 0, nameAndKeyHash, offset, hlen);

        hashes.put(ha, nameAndKeyHash);
      } catch (Exception e) {
        LOG.warn("could not compute hash of {}", ha, e);
      }
    }
    return hashes;
  } // method hashNameAndKey

}
