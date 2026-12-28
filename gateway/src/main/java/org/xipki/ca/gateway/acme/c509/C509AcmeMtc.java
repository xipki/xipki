// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.c509;

import org.xipki.pkix.mtc.CertificatePropertyList;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.pkix.mtc.TrustAnchorIdPattern;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.mtc.C509ChainWithProperties;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.acme.c509.C509Acme;

import java.util.Collections;

/**
 * CBOR ACME for C509 Merkle Tree Certificates (draft-liao-acme-c509, section "Merkle Tree
 * Certificates") with the media type {@code application/cose-c509-chain-with-properties+cbor}
 * (draft-liao-cose-c509-additions).
 *
 * @author Lijun Liao (xipki)
 */
final class C509AcmeMtc {

  /**
   * Relation of the URL of the landmark-relative certificate
   * (draft-ietf-plants-merkle-tree-certs, section 9.1).
   */
  static final String REL_ACME_OPTIONAL_ALTERNATE = "acme-optional-alternate";

  /** The encoded empty CertificatePropertyList. */
  private static final byte[] NO_PROPERTIES = {0, 0};

  private C509AcmeMtc() {
  }

  static boolean acceptsProperties(String accept) {
    if (accept == null) {
      return false;
    }

    for (String token : accept.split(",")) {
      int idx = token.indexOf(';');
      String mediaType = (idx == -1 ? token : token.substring(0, idx)).trim();
      if (C509Acme.CT_CERT_CHAIN_WITH_PROPERTIES.equalsIgnoreCase(mediaType)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Properties of a standalone certificate: trust anchor ID is the CA ID
   * (draft-ietf-plants-merkle-tree-certs, section 8.1), the trust anchor group pattern
   * caID.2.{0-}.{0-} (section 8.2.1).
   */
  static byte[] standaloneProperties(C509Certificate cert) throws CodecException {
    TrustAnchorId caId = caId(cert);
    TrustAnchorIdPattern group = TrustAnchorIdPattern.ofPrefix(caId.child(2),
        0, TrustAnchorIdPattern.INFINITY, 0, TrustAnchorIdPattern.INFINITY);
    return CertificatePropertyList.of(caId, Collections.singletonList(group)).encode();
  }

  /**
   * Properties of a landmark-relative certificate: trust anchor ID caID.1.N.L (section 8.2),
   * the trust anchor group pattern caID.2.N.{L-} (section 8.2.1).
   */
  static byte[] landmarkProperties(C509Certificate cert, int logNumber, long landmarkNumber)
      throws CodecException {
    TrustAnchorId caId = caId(cert);
    TrustAnchorIdPattern group = TrustAnchorIdPattern.ofPrefix(caId.child(2, logNumber),
        landmarkNumber, TrustAnchorIdPattern.INFINITY);
    return CertificatePropertyList.of(caId.landmarkId(logNumber, landmarkNumber),
        Collections.singletonList(group)).encode();
  }

  private static TrustAnchorId caId(C509Certificate cert) throws CodecException {
    TrustAnchorId caId = TrustAnchorId.fromC509Name(cert.issuer());
    if (caId == null) {
      throw new CodecException("issuer is not a trust anchor ID");
    }
    return caId;
  }

  /**
   * Encodes the C509ChainWithProperties. The certificate of the trust anchor must be omitted.
   *
   * @param properties the encoded CertificatePropertyList, {@code null} if there are none.
   * @param chain the chain without the trust anchor.
   */
  static byte[] body(byte[] properties, CoseC509 chain) {
    return new C509ChainWithProperties(properties == null ? NO_PROPERTIES : properties, chain)
        .getEncoded();
  }

}
