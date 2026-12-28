// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.x509;

import org.junit.Assert;
import org.junit.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Tests {@link X509AcmeCertUtil}.
 *
 * @author Lijun Liao (xipki)
 */
public class X509AcmeCertUtilTest {

  @Test
  public void checkCertFormat() {
    // absent: X.509
    Assert.assertNull(X509AcmeCertUtil.checkCertFormat(Map.of(), "db"));
    Assert.assertNull(X509AcmeCertUtil.checkCertFormat(Map.of("CERTFORMAT", "X509"), "db"));

    for (String invalid : new String[]{"C509", "x509", "", "X.509"}) {
      String error = X509AcmeCertUtil.checkCertFormat(Map.of("CERTFORMAT", invalid), "db");
      Assert.assertNotNull("accepted '" + invalid + "'", error);
      Assert.assertTrue(error, error.contains("db has the certificate format '" + invalid + "'"));
    }
  }

  @Test
  public void keyTypes() {
    Assert.assertEquals(Set.of("1.2.840.10045.2.1"),
        X509AcmeCertUtil.parseKeyTypes(List.of("1.2.840.10045.2.1")));
    Assert.assertEquals(Set.of(), X509AcmeCertUtil.parseKeyTypes(null));
  }

}
