// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.c509;

import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.crl.C509CRLInfo;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509BasicConstraints;
import org.xipki.ca.mgmt.db.CertDbInfo;
import org.xipki.ca.mgmt.db.CrlDbInfo;
import org.xipki.ca.mgmt.db.DbCertFormat;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.C509Crl;
import org.xipki.pkix.cert.CertFormat;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.FpIdCalculator;

import java.io.IOException;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;

/**
 * C509 certificates and CRLs, the format of xipki-c509.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509DbCertFormat extends DbCertFormat {

  public static final C509DbCertFormat INSTANCE = new C509DbCertFormat();

  private C509DbCertFormat() {
  }

  @Override
  public CertFormat format() {
    return CertFormat.C509;
  }

  @Override
  public String nameMaxLenKey() {
    return "NAME_MAXLEN";
  }

  @Override
  public boolean hasRevInvTimeColumn() {
    return false;
  }

  @Override
  public boolean hasCrlInfoColumn() {
    return true;
  }

  @Override
  public CertDbInfo parseCert(byte[] encodedCert, int maxNameLen) throws CertificateException {
    C509Certificate cert;
    try {
      cert = C509Certificate.parse(encodedCert);
    } catch (Exception ex) {
      throw new CertificateException("could not parse C509 certificate: " + ex.getMessage(), ex);
    }

    C509AltName san = cert.extensions().subjectAltName();
    C509BasicConstraints bc = cert.extensions().basicConstraints();
    boolean ee = bc == null || !bc.isCA();

    return new CertDbInfo(cert.serialNumber(),
        C509Util.cutC509Name(cert.subject(), maxNameLen),
        C509Util.fpCanonicalizedName(cert.subject()),
        san == null ? null : FpIdCalculator.hash(san.getEncoded()),
        cert.notBefore(), cert.notAfter(), ee);
  }

  @Override
  public CrlDbInfo parseCrl(byte[] encodedCrl) throws CRLException {
    C509Crl crl = C509Util.parseCrl(encodedCrl);
    byte[] crlInfo;
    try {
      // CRLINFO is derived from the CRL, in the same way as the CA does it.
      crlInfo = C509CRLInfo.fromCRL(crl.getC509()).getEncoded();
    } catch (Exception ex) {
      throw new CRLException("could not derive CRLINFO: " + ex.getMessage(), ex);
    }
    return new CrlDbInfo(crl.crlNumber(), crl.baseCrlNumber(), crl.thisUpdate(),
        crl.nextUpdate(), crlInfo);
  }

  @Override
  public String encodePemCertificates(byte[][] encodedCerts) {
    return C509Util.encodePemCertificates(encodedCerts);
  }

  @Override
  public List<byte[]> parsePemCertificates(String pemCerts) throws CertificateException {
    List<C509Cert> certs;
    try {
      certs = C509Util.listPemCertificates(pemCerts);
    } catch (IOException ex) {
      throw new CertificateException(ex.getMessage(), ex);
    }

    List<byte[]> ret = new ArrayList<>(certs.size());
    for (C509Cert cert : certs) {
      ret.add(cert.getEncoded());
    }
    return ret;
  }

}
