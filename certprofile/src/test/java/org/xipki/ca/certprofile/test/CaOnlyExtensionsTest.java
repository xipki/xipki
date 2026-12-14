// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.test;

import org.bouncycastle.asn1.DERNull;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.profile.id.ExtensionID;
import org.xipki.ca.certprofile.xijson.conf.ConstantExtnValue;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.util.extra.exception.CertprofileException;

import java.util.Collections;
import java.util.Map;

/**
 * The values of the extensions SubjectKeyIdentifier, AuthorityKeyIdentifier, IssuerAltName,
 * AuthorityInfoAccess, CRLDistributionPoints, FreshestCRL, SignedCertificateTimestampList,
 * BasicConstraints, KeyUsage, ExtendedKeyUsage, OCSP NoCheck and CertificatePolicies are
 * computed by the CA: constant values are not permitted.
 *
 * @author Lijun Liao (xipki)
 */
public class CaOnlyExtensionsTest {

  @Test
  public void testConstantNotPermitted() throws Exception {
    ExtensionID[] types = {ExtensionID.subjectKeyIdentifier,
        ExtensionID.authorityKeyIdentifier, ExtensionID.issuerAltName,
        ExtensionID.authorityInfoAccess, ExtensionID.crlDistributionPoints,
        ExtensionID.freshestCRL, ExtensionID.signedCertificateTimestampList,
        ExtensionID.basicConstraints, ExtensionID.keyUsage, ExtensionID.extendedKeyUsage,
        ExtensionID.ocspNoCheck, ExtensionID.certificatePolicies};
    for (ExtensionID type : types) {
      try {
        buildConstantExtensions(type);
        Assert.fail("CertprofileException expected for constant " + type);
      } catch (CertprofileException ex) {
        Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("not permitted"));
      }
    }
  }

  @Test
  public void testConstantPermitted() throws Exception {
    Assert.assertEquals(1, buildConstantExtensions(ExtensionID.inhibitAnyPolicy).size());
  }

  private static Map<?, ?> buildConstantExtensions(ExtensionID type)
      throws Exception {
    ExtensionType extn = new ExtensionType(type, false, false);
    extn.setConstant(new ConstantExtnValue(ConstantExtnValue.Type.ASN1,
        DERNull.INSTANCE.getEncoded()));

    XijsonCertprofileType conf = new XijsonCertprofileType();
    conf.setExtensions(Collections.singletonList(extn));
    return conf.buildConstantExtensions();
  }

}
