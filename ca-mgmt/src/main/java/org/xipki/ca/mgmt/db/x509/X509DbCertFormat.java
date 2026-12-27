// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.x509;

import org.xipki.asn1.x509.Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.TBSCertificate;
import org.xipki.ca.mgmt.db.CertDbInfo;
import org.xipki.ca.mgmt.db.CrlDbInfo;
import org.xipki.ca.mgmt.db.DbCertFormat;
import org.xipki.codec.x509.id.ExtensionOIDs;
import org.xipki.pkix.cert.CertFormat;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.cert.X509Crl;
import org.xipki.pkix.util.FpIdCalculator;
import org.xipki.pkix.util.X509Util;

import java.io.IOException;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;

/**
 * X.509 certificates and CRLs, the format of xipki.
 *
 * @author Lijun Liao (xipki)
 */
public final class X509DbCertFormat extends DbCertFormat {

  public static final X509DbCertFormat INSTANCE = new X509DbCertFormat();

  private X509DbCertFormat() {
  }

  @Override
  public CertFormat format() {
    return CertFormat.X509;
  }

  @Override
  public String nameMaxLenKey() {
    return "X500NAME_MAXLEN";
  }

  @Override
  public boolean hasRevInvTimeColumn() {
    return true;
  }

  @Override
  public boolean hasCrlInfoColumn() {
    return false;
  }

  @Override
  public CertDbInfo parseCert(byte[] encodedCert, int maxNameLen) throws CertificateException {
    TBSCertificate tbs;
    try {
      tbs = Certificate.fromEncoded(encodedCert).getTBSCertificate();
    } catch (Exception ex) {
      throw new CertificateException("could not parse X.509 certificate: " + ex.getMessage(), ex);
    }

    Extension san = tbs.getExtension(ExtensionOIDs.subjectAlternativeName);
    Extension bc = tbs.getExtension(ExtensionOIDs.basicConstraints);
    boolean ee = bc == null || !bc.getBasicConstraints().isCA();

    return new CertDbInfo(tbs.getSerialNumber().getValue(),
        X509Util.cutX500Name(tbs.getSubject(), maxNameLen),
        X509Util.fpCanonicalizedName(tbs.getSubject()),
        san == null ? null : FpIdCalculator.hash(san.extnValue()),
        tbs.notBefore(), tbs.notAfter(), ee);
  }

  @Override
  public CrlDbInfo parseCrl(byte[] encodedCrl) throws CRLException {
    X509Crl crl = X509Util.parseCrl(encodedCrl);
    return new CrlDbInfo(crl.crlNumber(), crl.baseCrlNumber(), crl.thisUpdate(),
        crl.nextUpdate(), null);
  }

  @Override
  public String encodePemCertificates(byte[][] encodedCerts) {
    return X509Util.encodePemCertificates(encodedCerts);
  }

  @Override
  public List<byte[]> parsePemCertificates(String pemCerts) throws CertificateException {
    List<X509Cert> certs;
    try {
      certs = X509Util.listPemCertificates(pemCerts);
    } catch (IOException ex) {
      throw new CertificateException(ex.getMessage(), ex);
    }

    List<byte[]> ret = new ArrayList<>(certs.size());
    for (X509Cert cert : certs) {
      ret.add(cert.getEncoded());
    }
    return ret;
  }

}
