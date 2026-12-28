// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client;

import java.util.List;

/**
 * Certificate chain with properties (draft-ietf-tls-trust-anchor-ids, section 7.3, and for C509
 * draft-liao-cose-c509-additions), as returned for Merkle Tree Certificates
 * (draft-ietf-plants-merkle-tree-certs, section 9).
 *
 * @author Lijun Liao (xipki)
 */
public final class CertChainWithProperties {

  private final byte[] properties;

  private final List<byte[]> certs;

  private final String alternateUrl;

  CertChainWithProperties(byte[] properties, List<byte[]> certs, String alternateUrl) {
    this.properties = properties;
    this.certs = certs;
    this.alternateUrl = alternateUrl;
  }

  /**
   * Returns the TLS-encoded CertificatePropertyList, or {@code null} if absent.
   * @return the CertificatePropertyList.
   */
  public byte[] properties() {
    return properties;
  }

  /**
   * Returns the encoded certificates, end-entity certificate first.
   * @return the certificates.
   */
  public List<byte[]> certs() {
    return certs;
  }

  /**
   * Returns the URL of the link relation {@code acme-optional-alternate}, or {@code null}.
   * @return the URL of the alternate certificate.
   */
  public String alternateUrl() {
    return alternateUrl;
  }

}
