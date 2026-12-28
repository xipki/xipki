// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.c509.ext.C509AccessDescription;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.ext.C509InfoAccess;
import org.xipki.c509.registry.ConstAccessMethod;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.ExtensionsVariant;

/**
 * Check of the extension SubjectInfoAccess in C509 certificates.
 *
 * @author Lijun Liao (xipki)
 */
public class C509SubjectInfoAccessTest {

  private static final String PROFILE =
      "{\"certLevel\": \"EndEntity\", \"validity\": \"1y\", \"notBeforeTime\": \"current\","
      + " \"subject\": [{\"type\": \"commonName\"}],"
      + " \"extensions\": [{\"type\": \"SubjectInfoAccess\", \"required\": true,"
      + " \"inRequest\": \"required\", \"subjectInfoAccess\": {\"accesses\": [{"
      + " \"accessMethod\": \"CARepository\", \"accessLocation\": {\"modes\": [\"uri\"]}}]}}]}";

  @Test
  public void allowedAccessMethod() throws Exception {
    Assert.assertEquals("", check(ConstAccessMethod.caRepository));
  }

  @Test
  public void notAllowedAccessMethod() throws Exception {
    String msg = check(ConstAccessMethod.ocsp);
    Assert.assertTrue(msg, msg.contains("is not allowed"));
  }

  private static String check(int accessMethod) throws Exception {
    XijsonCertprofile certprofile = new XijsonCertprofile();
    certprofile.initialize(CertFormat.C509, PROFILE);
    ExtensionsChecker caller = new ExtensionsChecker(
        CertFormat.C509, XijsonCertprofileType.parse(StringUtil.toUtf8Bytes(PROFILE)), certprofile);

    C509Extension extn = C509Extension.nonCritical(ConstExtensionId.subjectInfoAccess,
        C509InfoAccess.of(new C509AccessDescription(accessMethod, "http://example.org/repo")));
    StringBuilder failureMsg = new StringBuilder();
    new C509ExtensionChecker(caller).checkExtnSubjectInfoAccess(
        failureMsg, ExtensionVariant.ofC509(extn),
        ExtensionsVariant.ofC509(C509Extensions.of(extn)));
    return failureMsg.toString();
  }

}
