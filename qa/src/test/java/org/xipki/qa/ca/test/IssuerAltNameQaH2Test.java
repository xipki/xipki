// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.ca.server.test.CertFormatTests;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.util.CertUtil;
import org.xipki.qa.ValidationIssue;
import org.xipki.qa.ValidationResult;
import org.xipki.qa.ca.CertprofileQa;
import org.xipki.qa.ca.IssuerInfo;
import org.xipki.util.misc.NameId;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;

/**
 * QA check of the IssuerAltName of certificates issued by a CA whose SubjectAltName is
 * configured in the extraControl (#404), with the field subjectAltNames of the issuer.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class IssuerAltNameQaH2Test {

  private static final String SUBJECT = "CN=tls1.myorg.org,O=myorg,C=DE";

  private static final List<String> CA_SANS =
      List.of("[uri]https://iaca.example.org", "[rfc822]pki@example.org");

  private static CaH2TestEnv env;

  @Parameterized.Parameter
  public CertFormat format;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @AfterClass
  public static void shutdown() {
    if (env != null) {
      env.close();
      env = null;
    }
  }

  @Test
  public void issuerAltNameFromConfiguredSubjectAltName() throws Exception {
    shutdown();
    env = new CaH2TestEnv(format);
    CaManagerImpl caManager = env.caManager();

    String tlsConf = Files.readString(Paths.get("../assemblies/xipki-qa/src/assembly/unfiltered/"
        + format.name().toLowerCase() + "/xipki-qa-cli/qa/certprofile/certprofile-tls.json"));
    String requiredConf = withIssuerAltName(tlsConf, true);
    String optionalConf = withIssuerAltName(tlsConf, false);
    addProfile(caManager, "tls-ian", requiredConf);
    addProfile(caManager, "tls-ian-optional", optionalConf);

    AltNameVariant caSan = AltNameVariant.of(format, CA_SANS);
    IssuerInfo withSan = issuerInfo(caManager, caSan);
    IssuerInfo withoutSan = issuerInfo(caManager, null);
    IssuerInfo otherSan = issuerInfo(caManager,
        AltNameVariant.of(format, List.of("[uri]https://other.example.org")));

    // CA without SubjectAltName: an optional IssuerAltName is not added, and not expected
    Issued issued = issue(caManager, "tls-ian-optional");
    Assert.assertNull(issued.cert(ExtensionID.issuerAltName));
    assertQa(true, optionalConf, issued, withoutSan);

    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, CaH2TestEnv.CA_NAME));
    change.setExtraControl(new ConfPairs(PublicCaInfo.EXTRA_CONTROL_SAN,
        String.join("|", CA_SANS)).getEncoded());
    caManager.changeCa(change);
    try {
      issued = issue(caManager, "tls-ian");
      Assert.assertNotNull(issued.cert(ExtensionID.issuerAltName));
      assertQa(true, requiredConf, issued, withSan);
      assertQa(false, requiredConf, issued, withoutSan);
      assertQa(false, requiredConf, issued, otherSan);

      // optional IssuerAltName: added and expected
      issued = issue(caManager, "tls-ian-optional");
      Assert.assertNotNull(issued.cert(ExtensionID.issuerAltName));
      assertQa(true, optionalConf, issued, withSan);
    } finally {
      change.setExtraControl(CaManager.NULL);
      caManager.changeCa(change);
    }
  }

  private static String withIssuerAltName(String conf, boolean required) {
    Assert.assertTrue(conf.contains("\"extensions\": ["));
    return conf.replace("\"extensions\": [", "\"extensions\": [\n    {\"type\": \"IssuerAltName\""
        + ", \"required\": " + required + "},");
  }

  private static void addProfile(CaManagerImpl caManager, String name, String conf)
      throws Exception {
    caManager.addCertprofile(new CertprofileEntry(new NameId(null, name), "xijson", conf));
    caManager.addCertprofileToCa(name, CaH2TestEnv.CA_NAME);
  }

  private IssuerInfo issuerInfo(CaManagerImpl caManager, AltNameVariant subjectAltName)
      throws Exception {
    CaUris uris = caManager.getCa(CaH2TestEnv.CA_NAME).base().caUris();
    return new IssuerInfo(uris.cacertUris(), uris.ocspUris(), uris.crlUris(),
        uris.deltaCrlUris(), env.caCertVariant().getEncoded(), true, subjectAltName);
  }

  private Issued issue(CaManagerImpl caManager, String profile) throws Exception {
    NameVariant subject = CertFormatTests.name(format, SUBJECT);
    SubjectPublicKeyInfoVariant publicKey = CertFormatTests.newKey(format, KeySpec.P256);
    RequestorInfo requestor = new RequestorInfo.ByCaRequestorInfo(
        caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA));
    byte[] cert = caManager.getCaInstance(CaH2TestEnv.CA_NAME).generateCert(requestor,
        new CertTemplateData(subject, publicKey, null, null, null, profile), null)
        .cert().getEncodedCert();
    return new Issued(cert, subject, publicKey);
  }

  private void assertQa(boolean expected, String profileConf, Issued issued,
                        IssuerInfo issuerInfo) throws Exception {
    CertprofileQa qa = new CertprofileQa(format, profileConf.getBytes(StandardCharsets.UTF_8));
    ValidationResult result = qa.checkCert(
        issued.encoded, issuerInfo, issued.subject, issued.publicKey, null);
    StringBuilder failures = new StringBuilder();
    for (ValidationIssue issue : result.getFailedValidationIssues()) {
      failures.append("\n  ").append(issue.getCode()).append(": ")
          .append(issue.getFailureMessage());
    }
    Assert.assertEquals("QA result:" + failures, expected, result.isAllSuccessful());
    if (!expected) {
      Assert.assertTrue(failures.toString(), failures.toString().contains("issuer"));
    }
  }

  private static final class Issued {

    private final byte[] encoded;

    private final NameVariant subject;

    private final SubjectPublicKeyInfoVariant publicKey;

    private Issued(byte[] encoded, NameVariant subject, SubjectPublicKeyInfoVariant publicKey) {
      this.encoded = encoded;
      this.subject = subject;
      this.publicKey = publicKey;
    }

    ExtensionVariant cert(ExtensionID type) throws Exception {
      return CertUtil.parseCert(encoded).getExtension(type);
    }

  }

}
