// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme;

import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstGeneralNameTag;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.codec.c509.id.ConstPublicKeyAlgorithm;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.CertFormat;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.CertUtil;

import java.math.BigInteger;
import java.security.cert.CertificateException;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * C509 certificates and CSRs, the format of xipki-c509.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509AcmeCertFormat extends AcmeCertFormat {

  public static final C509AcmeCertFormat INSTANCE = new C509AcmeCertFormat();

  private C509AcmeCertFormat() {
  }

  @Override
  public CertFormat format() {
    return CertFormat.C509;
  }

  @Override
  public AcmeCsr parseCsr(byte[] csrBytes) throws OperationException {
    C509CertificationRequest csr;
    byte[] encoded;
    try {
      encoded = CertUtil.toRawEncoded(Args.notNull(csrBytes, "csrBytes"));
      csr = C509CertificationRequest.parse(encoded);
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }

    try {
      C509Extensions extns = csr.requestedExtensions();
      C509AltName san = (extns == null) ? null : extns.subjectAltName();

      List<String> sanNames = null;
      if (san != null) {
        sanNames = new ArrayList<>();
        for (C509GeneralName gn : san.names().asList()) {
          sanNames.add(gn.tag() == ConstGeneralNameTag.dNSName ? gn.text() : null);
        }
      }

      return new AcmeCsr(encoded,
          Integer.toString(csr.body().subjectPublicKey().algorithm()),
          C509Util.getCommonName(csr.body().subject()), sanNames,
          extns == null ? null : extns.getEncoded(),
          csr.body().subjectPublicKey().getEncoded());
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid CSR: " + ex.getMessage());
    }
  }

  @Override
  public AcmeCert parseCert(byte[] certBytes) throws CertificateException {
    final C509Certificate cert;
    try {
      cert = C509Certificate.parse(certBytes);
    } catch (Exception ex) {
      throw new CertificateException("could not parse C509 certificate: " + ex.getMessage(), ex);
    }

    return new AcmeCert() {
      @Override
      public byte[] encodedIssuer() {
        return cert.issuer().getEncoded();
      }

      @Override
      public byte[] encodedSubject() {
        return cert.subject().getEncoded();
      }

      @Override
      public String issuerText() {
        return cert.issuer().getNameText();
      }

      @Override
      public String subjectText() {
        return cert.subject().getNameText();
      }

      @Override
      public BigInteger serialNumber() {
        return cert.serialNumber();
      }

      @Override
      public long notAfter() {
        return cert.notAfter().getEpochSecond();
      }

      @Override
      public boolean matchKey(Map<String, String> jwk) throws InvalidKeySpecException {
        return AcmeUtils.matchKey(jwk, cert.body().subjectPublicKey());
      }
    };
  }

  /**
   * The key types are C509 public key algorithms, given by the name (e.g. ec_secp256r1,
   * ecsecp256r1 or ec-secp256r1) or the decimal code (e.g. 1), see
   * {@link ConstPublicKeyAlgorithm#code(String)}. They are returned as decimal codes.
   */
  @Override
  public Set<String> parseKeyTypes(List<String> keyTypes, String profileName)
      throws InvalidConfException {
    if (keyTypes == null || keyTypes.isEmpty()) {
      throw new InvalidConfException("keyTypes of the CA profile " + profileName
          + " must not be empty");
    }
    Set<String> ret = new HashSet<>();
    for (String keyType : keyTypes) {
      Integer code = ConstPublicKeyAlgorithm.code(keyType);
      if (code == null) {
        throw new InvalidConfException("unknown C509 public key algorithm '" + keyType
            + "' in the CA profile " + profileName);
      }
      ret.add(code.toString());
    }
    return ret;
  }

  /**
   * C509 and X.509 certificates of the validated server are accepted.
   */
  @Override
  public boolean acceptsC509ServerCertificate() {
    return true;
  }

  @Override
  public String encodePemCertificates(byte[][] certs) {
    return C509Util.encodePemCertificates(certs);
  }

}
