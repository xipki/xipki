// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.id.ExtensionID;

/**
 * The values of the extensions SubjectKeyIdentifier, AuthorityKeyIdentifier, IssuerAltName,
 * AuthorityInfoAccess, CRLDistributionPoints, FreshestCRL, SignedCertificateTimestampList,
 * BasicConstraints, KeyUsage, ExtendedKeyUsage, OCSP NoCheck and CertificatePolicies are
 * computed by the CA: constant values are not permitted.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class CaOnlyExtensionsTest {

  @Parameterized.Parameter
  public CertFormat format;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  private static final String SUBJECT = "{\"type\": \"commonName\"}";

  @Test
  public void constantNotPermitted() {
    ExtensionID[] types = {ExtensionID.subjectKeyIdentifier,
        ExtensionID.authorityKeyIdentifier, ExtensionID.issuerAltName,
        ExtensionID.authorityInfoAccess, ExtensionID.crlDistributionPoints,
        ExtensionID.freshestCRL, ExtensionID.signedCertificateTimestampList,
        ExtensionID.basicConstraints, ExtensionID.keyUsage, ExtensionID.extendedKeyUsage,
        ExtensionID.ocspNoCheck, ExtensionID.certificatePolicies};
    for (ExtensionID type : types) {
      CertprofileException ex = Assert.assertThrows(type.mainAlias(),
          CertprofileException.class, () -> profile(type));
      Assert.assertTrue(ex.getMessage(),
          ex.getMessage().contains("constant value is not permitted"));
    }
  }

  @Test
  public void constantPermitted() throws Exception {
    profile(ExtensionID.inhibitAnyPolicy);
  }

  private void profile(ExtensionID type) throws CertprofileException {
    String extn = "{\"type\": \"" + type.mainAlias() + "\", \"required\": true, "
        + "\"constant\": {\"type\": \"INTEGER\", \"value\": \"0\"}}";
    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(format, XijsonCertprofileTest.build("", SUBJECT, extn));
  }

}
