// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.CertprofileValidator;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.crypto.core.CertFormat;

import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * The {@link CertprofileValidator} rejects CA/Browser Forum subscriber profiles whose validity
 * exceeds the maximum of the Baseline Requirements (ballot SC-081: 200 days since 2026-03-15).
 *
 * @author Lijun Liao (xipki)
 */
public class CabSubscriberValidityTest {

  private static final String PROFILE = "../assemblies/xipki-qa/src/assembly/unfiltered/x509/" +
      "xipki-qa-cli/qa/cab/certprofile/certprofile-cab-domain-validated.json";

  @Test
  public void formerMaximumIsRejected() throws Exception {
    String conf = Files.readString(Paths.get(PROFILE));
    Assert.assertTrue(conf.contains("\"validity\": \"199d\""));

    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(CertFormat.X509, conf.replace("\"199d\"", "\"397d\""));
    try {
      CertprofileValidator.validate(profile);
      Assert.fail("397 days accepted for a CA/B subscriber certificate");
    } catch (CertprofileException ex) {
      Assert.assertTrue(ex.getMessage(),
          ex.getMessage().contains("exceeds the maximal validity"));
    }
  }

}
