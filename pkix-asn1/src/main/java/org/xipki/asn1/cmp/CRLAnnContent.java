// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.cmp;

import org.xipki.asn1.x509.X509CertificateList;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.exception.CodecException;

import java.util.List;

/**
 *  CRLAnnContent ::= SEQUENCE OF CertificateList
 *
 * @author Lijun Liao (xipki)
 */
public class CRLAnnContent extends X509CertificateList.Seq0 {

  public CRLAnnContent(X509CertificateList... entries) {
    super(entries);
  }

  public CRLAnnContent(List<X509CertificateList> entries) {
    super(entries);
  }

  protected CRLAnnContent(Asn1Sequence seq) throws CodecException {
    super(seq);
  }

  public static CRLAnnContent fromAsn1(Asn1Sequence seq) throws CodecException {
    return new CRLAnnContent(seq);
  }

}
