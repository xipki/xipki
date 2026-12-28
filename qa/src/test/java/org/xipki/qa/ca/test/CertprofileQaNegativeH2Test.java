// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca.test;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.ca.server.test.CertFormatTests;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.qa.ValidationIssue;
import org.xipki.qa.ValidationResult;
import org.xipki.qa.ca.CertprofileQa;
import org.xipki.qa.ca.IssuerInfo;
import org.xipki.qa.ca.SubjectChecker;
import org.xipki.util.misc.NameId;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

/**
 * The QA checker detects a certificate which does not match the profile, so that
 * {@link CertprofileQaH2Test} does not pass with a checker that accepts everything.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class CertprofileQaNegativeH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static CaH2TestEnv env;

  private static IssuerInfo issuerInfo;

  private static byte[] tlsCert;

  private static NameVariant subject;

  private static SubjectPublicKeyInfoVariant publicKey;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat);
    CaManagerImpl caManager = env.caManager();
    caManager.addCertprofile(new CertprofileEntry(new NameId(null, "tls"), "xijson",
        Files.readString(profileFile(certFormat, "tls"))));
    caManager.addCertprofileToCa("tls", CaH2TestEnv.CA_NAME);

    CaUris uris = caManager.getCa(CaH2TestEnv.CA_NAME).base().caUris();
    issuerInfo = new IssuerInfo(uris.cacertUris(), uris.ocspUris(), uris.crlUris(),
        uris.deltaCrlUris(), env.caCertVariant().getEncoded(), true);

    subject = CertFormatTests.name(certFormat, "CN=tls1.myorg.org,O=myorg,C=DE");
    publicKey = CertFormatTests.newKey(certFormat, KeySpec.P256);
    RequestorInfo requestor = new RequestorInfo.ByCaRequestorInfo(
        caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA));
    tlsCert = caManager.getCaInstance(CaH2TestEnv.CA_NAME).generateCert(requestor,
        new CertTemplateData(subject, publicKey, null, null, null, "tls"), null)
        .cert().getEncodedCert();
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void matchingProfilePasses() throws Exception {
    Assert.assertTrue(check("tls", subject, publicKey).isAllSuccessful());
  }

  @Test
  public void otherProfileFails() throws Exception {
    Assert.assertFalse(check("smime", subject, publicKey).isAllSuccessful());
  }

  @Test
  public void otherRequestedSubjectFails() throws Exception {
    Assert.assertFalse(check("tls", CertFormatTests.name(format, "CN=other.myorg.org,O=myorg,C=DE"),
        publicKey).isAllSuccessful());
  }

  @Test
  public void otherRequestedPublicKeyFails() throws Exception {
    SubjectPublicKeyInfoVariant otherKey = CertFormatTests.newKey(format, KeySpec.P256);
    Assert.assertFalse(check("tls", subject, otherKey).isAllSuccessful());
  }

  @Test
  public void otherSubjectAltNameFails() throws Exception {
    // the SubjectAltName of the profile tls is derived from the commonName
    ValidationIssue issue = issue(check("tls",
        CertFormatTests.name(format, "CN=other.myorg.org,O=myorg,C=DE"), publicKey),
        ".EXT.subjectAlt");
    Assert.assertTrue(issue.isFailed());
    Assert.assertTrue(issue.getFailureMessage(),
        issue.getFailureMessage().contains("1-th name does not match"));
  }

  @Test
  public void issuerWithOneTypeOfAiaUris() throws Exception {
    byte[] caCert = issuerInfo.getCert().getEncoded();
    byte[] conf = Files.readAllBytes(profileFile(format, "tls"));
    CertprofileQa qa = new CertprofileQa(format, conf);

    IssuerInfo ocspOnly = new IssuerInfo(null, List.copyOf(issuerInfo.getOcspUrls()),
        null, null, caCert, true);
    ValidationIssue issue = issue(qa.checkCert(tlsCert, ocspOnly, subject, publicKey, null),
        ".EXT.authorityInfo");
    Assert.assertEquals("number of AIA caIssuer URIs is '1' but expected '0';",
        issue.getFailureMessage());

    IssuerInfo caIssuersOnly = new IssuerInfo(List.copyOf(issuerInfo.getCaIssuerUrls()), null,
        null, null, caCert, true);
    issue = issue(qa.checkCert(tlsCert, caIssuersOnly, subject, publicKey, null),
        ".EXT.authorityInfo");
    Assert.assertEquals("number of AIA OCSP URIs is '1' but expected '0';",
        issue.getFailureMessage());
  }

  @Test
  public void moreRdnsThanRequested() throws Exception {
    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(format, Files.readString(profileFile(format, "multiple-ous")));
    List<ValidationIssue> issues = new SubjectChecker(profile.subjectControl()).checkSubject(
        CertFormatTests.name(format, "CN=a1,OU=A12345,OU=54321,O=myorg,C=DE"),
        CertFormatTests.name(format, "CN=a1,OU=A12345,O=myorg,C=DE"));
    Assert.assertTrue(issues.stream().anyMatch(m -> m.isFailed()
        && m.getFailureMessage().contains("not contained in the request")));
  }

  @Test
  public void x509TimeEncodingIsReported() throws Exception {
    Assume.assumeTrue(format == CertFormat.X509);
    ValidationResult result = check("tls", subject, publicKey);
    Assert.assertNotNull(issue(result, "X509.NOTBEFORE.ENCODING"));
    Assert.assertNotNull(issue(result, "X509.NOTAFTER.ENCODING"));
  }

  private static ValidationIssue issue(ValidationResult result, String code) {
    return result.getValidationIssues().stream()
        .filter(m -> m.getCode().toLowerCase().contains(code.toLowerCase()))
        .findFirst().orElseThrow();
  }

  private ValidationResult check(
      String profile, NameVariant requestedSubject, SubjectPublicKeyInfoVariant requestedKey)
      throws Exception {
    byte[] conf = Files.readAllBytes(profileFile(format, profile));
    return new CertprofileQa(format, conf).checkCert(
        tlsCert, issuerInfo, requestedSubject, requestedKey, null);
  }

  private static Path profileFile(CertFormat certFormat, String name) {
    return Paths.get("../assemblies/xipki-qa/src/assembly/unfiltered/"
        + certFormat.name().toLowerCase() + "/xipki-qa-cli/qa/certprofile/certprofile-" + name
        + ".json");
  }

}
