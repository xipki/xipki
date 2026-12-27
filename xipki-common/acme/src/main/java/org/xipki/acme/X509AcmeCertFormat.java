// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme;

import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.asn1.x509.Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.id.ExtensionOIDs;
import org.xipki.pkix.cert.CertFormat;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.X509Util;

import java.math.BigInteger;
import java.security.cert.CertificateException;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * X.509 certificates and PKCS#10 CSRs, the format of xipki.
 *
 * @author Lijun Liao (xipki)
 */
public final class X509AcmeCertFormat extends AcmeCertFormat {

  public static final X509AcmeCertFormat INSTANCE = new X509AcmeCertFormat();

  private X509AcmeCertFormat() {
  }

  @Override
  public CertFormat format() {
    return CertFormat.X509;
  }

  @Override
  public AcmeCsr parseCsr(byte[] csrBytes) throws OperationException {
    CertificationRequest csr;
    byte[] encoded;
    try {
      encoded = CertUtil.toRawEncoded(Args.notNull(csrBytes, "csrBytes"));
      csr = CertificationRequest.fromEncoded(encoded);
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }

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

      return new AcmeCsr(encoded,
          csr.getSubjectPKInfo().getAlgorithm().getAlgorithm().getId(),
          X509Util.getCommonName(csr.getSubject()), sanNames,
          extns == null ? null : extns.getEncoded(),
          csr.getSubjectPKInfo().getEncoded());
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }
  }

  @Override
  public AcmeCert parseCert(byte[] certBytes) throws CertificateException {
    final Certificate cert;
    final long notAfter;
    try {
      cert = Certificate.fromEncoded(certBytes);
      notAfter = X509Util.extractCertNotAfter(certBytes);
    } catch (Exception ex) {
      throw new CertificateException("could not parse X.509 certificate: " + ex.getMessage(), ex);
    }

    return new AcmeCert() {
      @Override
      public byte[] encodedIssuer() {
        return cert.getIssuer().getEncoded();
      }

      @Override
      public byte[] encodedSubject() {
        return cert.getSubject().getEncoded();
      }

      @Override
      public String issuerText() {
        return X509Util.x500NameText(cert.getIssuer());
      }

      @Override
      public String subjectText() {
        return X509Util.x500NameText(cert.getSubject());
      }

      @Override
      public BigInteger serialNumber() {
        return cert.serialNumber();
      }

      @Override
      public long notAfter() {
        return notAfter;
      }

      @Override
      public boolean matchKey(Map<String, String> jwk) throws InvalidKeySpecException {
        return AcmeUtils.matchKey(jwk, cert.getSubjectPublicKeyInfo());
      }
    };
  }

  /**
   * The key types are the OIDs of the public key algorithms (e.g. 1.2.840.10045.2.1 for EC).
   * Without key types, the CA profile is used for no key.
   */
  @Override
  public Set<String> parseKeyTypes(List<String> keyTypes, String profileName) {
    return keyTypes == null ? new HashSet<>() : new HashSet<>(keyTypes);
  }

  /**
   * Only X.509 certificates of the validated server are accepted.
   */
  @Override
  public boolean acceptsC509ServerCertificate() {
    return false;
  }

  @Override
  public String encodePemCertificates(byte[][] certs) {
    return X509Util.encodePemCertificates(certs);
  }

}
