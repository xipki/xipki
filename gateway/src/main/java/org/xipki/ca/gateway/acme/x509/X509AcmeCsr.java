// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.x509;

import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.pkix.util.X509Util;

import java.util.ArrayList;
import java.util.List;

/**
 * The values of a CSR used by the ACME gateway.
 *
 * @author Lijun Liao (xipki)
 */
public final class X509AcmeCsr {

  private final X509CertificationRequest csr;

  private final byte[] encoded;

  private final String keyType;

  private final String commonName;

  private final List<String> subjectAltNames;

  private final byte[] encodedExtensions;

  private final byte[] encodedSubjectPublicKey;

  private final byte[] encodedSubject;

  /**
   * Constructor.
   *
   * @param csr the CSR.
   */
  X509AcmeCsr(X509CertificationRequest csr, byte[] encoded) throws OperationException {
    try {
      Extensions extns = csr.getExtensionRequest();
      Extension san = (extns == null) ? null
          : extns.getExtension(ExtensionOIDs.subjectAlternativeName);

      List<String> sanNames = null;
      if (san != null) {
        sanNames = new ArrayList<>();
        GeneralNames generalNames = san.getSubjectAlternativeName();
        for (GeneralName gn : generalNames) {
          sanNames.add(gn.getTagNo() == GeneralName.tag_dNSName ? gn.dNSName() : null);
        }
      }

      this.csr = csr;
      this.encoded = encoded;
      this.keyType = csr.getSubjectPKInfo().getAlgorithm().getAlgorithm().getId();
      this.commonName = X509Util.getCommonName(csr.getSubject());
      this.encodedExtensions = extns == null ? null : extns.getEncoded();
      this.encodedSubjectPublicKey = csr.getSubjectPKInfo().getEncoded();
      this.subjectAltNames = sanNames;
      this.encodedSubject = csr.getSubject().getEncoded();
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }
  }

  public X509CertificationRequest csr() {
    return csr;
  }

  public byte[] encoded() {
    return encoded;
  }

  public String keyType() {
    return keyType;
  }

  public String commonName() {
    return commonName;
  }

  /**
   * Returns the names of the extension subjectAlternativeName in the given order: the value of a
   * dNSName, null for any other name.
   *
   * @return the names, null if the extension is absent.
   */
  public List<String> subjectAltNames() {
    return subjectAltNames;
  }

  public byte[] encodedSubject() {
    return encodedSubject;
  }

  public byte[] encodedExtensions() {
    return encodedExtensions;
  }

  public byte[] encodedSubjectPublicKey() {
    return encodedSubjectPublicKey;
  }

}
