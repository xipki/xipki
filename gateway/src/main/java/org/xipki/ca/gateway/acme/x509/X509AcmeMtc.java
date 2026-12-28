// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.x509;

import org.xipki.pkix.mtc.CertificatePropertyList;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.pkix.mtc.TrustAnchorIdPattern;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.misc.PemEncoder.PemLabel;
import org.xipki.codec.util.XiArrays;

import java.util.Collections;

/**
 * ACME for Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs, section 9) with the
 * media type {@code application/pem-certificate-chain-with-properties}
 * (draft-ietf-tls-trust-anchor-ids, section 7.3).
 *
 * @author Lijun Liao (xipki)
 */
final class X509AcmeMtc {

  static final String CT_PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES =
      "application/pem-certificate-chain-with-properties";

  /**
   * Relation of the URL of the landmark-relative certificate, section 9.1.
   */
  static final String REL_ACME_OPTIONAL_ALTERNATE = "acme-optional-alternate";

  private X509AcmeMtc() {
  }

  /**
   * Returns the certificate if it is a Merkle Tree Certificate, otherwise {@code null}.
   * @param certBytes the DER-encoded certificate.
   * @return the parsed certificate, or {@code null}.
   */
  static X509Certificate parseMtcCertificate(byte[] certBytes) {
    try {
      X509Certificate cert = X509Certificate.fromEncoded(certBytes);
      return MtcVerifier.isMtcCertificate(cert) ? cert : null;
    } catch (CodecException ex) {
      return null;
    }
  }

  static boolean acceptsProperties(String accept) {
    if (accept == null) {
      return false;
    }

    for (String token : accept.split(",")) {
      int idx = token.indexOf(';');
      String mediaType = (idx == -1 ? token : token.substring(0, idx)).trim();
      if (CT_PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES.equalsIgnoreCase(mediaType)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Standalone certificate: trust anchor ID is the CA ID (section 8.1), the trust anchor
   * group pattern caID.2.{0-}.{0-} (section 8.2.1).
   */
  static byte[] standaloneBody(X509Certificate cert) throws CodecException {
    TrustAnchorId caId = caId(cert);
    TrustAnchorIdPattern group = TrustAnchorIdPattern.ofPrefix(caId.child(2),
        0, TrustAnchorIdPattern.INFINITY, 0, TrustAnchorIdPattern.INFINITY);
    return body(cert, caId, group);
  }

  /**
   * Landmark-relative certificate: trust anchor ID caID.1.N.L (section 8.2), the trust anchor
   * group pattern caID.2.N.{L-} (section 8.2.1).
   */
  static byte[] landmarkBody(X509Certificate cert, int logNumber, long landmarkNumber)
      throws CodecException {
    TrustAnchorId caId = caId(cert);
    TrustAnchorIdPattern group = TrustAnchorIdPattern.ofPrefix(caId.child(2, logNumber),
        landmarkNumber, TrustAnchorIdPattern.INFINITY);
    return body(cert, caId.landmarkId(logNumber, landmarkNumber), group);
  }

  private static TrustAnchorId caId(X509Certificate cert) throws CodecException {
    TrustAnchorId caId = TrustAnchorId.fromX500Name(cert.getTBSCertificate().getIssuer());
    if (caId == null) {
      throw new CodecException("issuer is not a trust anchor ID");
    }
    return caId;
  }

  /**
   * The first element is the CertificatePropertyList, the second the end-entity certificate;
   * the trust anchor (the CA certificate) is omitted (draft-ietf-tls-trust-anchor-ids, 7.3).
   */
  private static byte[] body(X509Certificate cert, TrustAnchorId trustAnchorId,
                             TrustAnchorIdPattern group) {
    CertificatePropertyList props = CertificatePropertyList.of(trustAnchorId,
        Collections.singletonList(group));
    return XiArrays.concatenate(
        PemEncoder.encode(props.encode(), PemLabel.CERTIFICATE_PROPERTIES),
        PemEncoder.encode(cert.getEncoded(), PemLabel.CERTIFICATE));
  }

}
