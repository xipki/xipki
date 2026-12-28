// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.asn1.x509.Extensions;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.ca.server.Ca;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.ca.server.test.CertFormatTests;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.qa.ValidationIssue;
import org.xipki.qa.ValidationResult;
import org.xipki.qa.ca.CertprofileQa;
import org.xipki.qa.ca.IssuerInfo;
import org.xipki.util.misc.NameId;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * Issues a certificate for the QA certificate profiles on the H2 CA of {@link CaH2TestEnv}
 * and checks it with the QA checker {@link CertprofileQa}.
 * The request inputs (subject, requested extensions) are the ones of the QA scripts.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class CertprofileQaH2Test {

  /** profile, requested subject, file with the requested extensions (in qa/extensions). */
  private static final String[][] CASES = {
      {"tls",                   "CN=tls1.myorg.org,O=myorg,C=DE",                 null},
      {"tls-c",                 "CN=tls-c1,O=myorg,C=DE",                         null},
      {"smime",                 "CN=smime1,E=InFo@myorg.com,O=myorg,C=DE",         null},
      {"smime-legacy",          "CN=smime-legacy1,E=InFo@myorg.com,O=myorg,C=DE",  null},
      {"ocsp",                  "CN=ocsp1,2.5.4.97=VATDE-123456789,O=myorg,C=DE",  null},
      {"multiple-ous",          "CN=multiple-ous1,OU=A12345,OU=54321,O=myorg,C=DE", null},
      {"qc",                    "CN=qc1,2.5.4.97=VATDE-123456789,O=myorg,C=DE",    null},
      {"fixed-partial-subject", "CN=fixed-partial-subject1",                       null},
      {"constant-ext",          "CN=constant-ext1,O=myorg,C=DE",                   null},
      {"max-time",              "CN=max-time1.myorg.org,O=myorg,C=DE",             null},
      {"subca",                 "CN=subca1,O=myorg,C=DE",                          null},
      {"microsoft",             "CN=microsoft.myorg.org,O=myorg,C=DE",             "microsoft.der"},
      {"gmt0015",               "CN=gmt0015.myorg.org,O=myorg,C=DE",               "gmt0015.der"},
      {"rpki",                  "CN=rpki.myorg.org,O=myorg,C=DE",                  "rpki.der"},
      {"spdm",                  "CN=spdm.myorg.org,O=myorg,C=DE",                  "spdm.der"},
      {"stir",                  "CN=spdm.myorg.org,O=myorg,C=DE",                  "stir.der"},
      {"rfc3739",               "CN=rfc3739.myorg.org,O=myorg,C=DE",               "rfc3739.der"},
      {"tcg",                   "CN=tcg.myorg.org,O=myorg,C=DE",                   "tcg.der"},
      {"othernames",            "CN=othernames.myorg.org,O=myorg,C=DE",
          "othernames.der"},
      {"caliptra",              "CN=caliptra.myorg.org",                           "caliptra.der"},
      {"ccc-e",                 "CN=ccc-e.myorg.org,O=myorg,C=DE",                 "ccc-e.der"},
      {"ccc-h",                 "CN=ccc-h.myorg.org,O=myorg,C=DE",                 "ccc-h.der"},
      {"ccc-k",                 "CN=ccc-k.myorg.org,O=myorg,C=DE",                 null},
      {"ccc-t",                 "CN=ccc-t.myorg.org,O=myorg,C=DE",                 "ccc-t.der"},
      {"brski",                 "CN=brski.myorg.org,O=myorg,C=DE",                 null},
      {"matter", "1.3.6.1.4.1.37244.1.1=1234567890ABCDEF,CN=matter.myorg.org,O=myorg,C=DE", null},
      {"mrtd",                  "CN=mrtd.myorg.org,O=myorg,C=DE",                  null},
      {"dice",                  "CN=dice.myorg.org,O=myorg,C=DE",                  null},
      {"rfc9608",               "CN=rfc9608.myorg.org,O=myorg,C=DE",               null}};

  /** The same for C509. The profiles with X.509-only extensions (ASN.1 syntax) do not apply. */
  private static final String[][] C509_CASES = {
      {"tls",                   "CN=tls1.myorg.org,O=myorg,C=DE",                 null},
      {"tls-c",                 "CN=tls-c1,O=myorg,C=DE",                         null},
      {"smime",                 "CN=smime1,E=InFo@myorg.com,O=myorg,C=DE",         null},
      {"smime-legacy",          "CN=smime-legacy1,E=InFo@myorg.com,O=myorg,C=DE",  null},
      {"ocsp",                  "CN=ocsp1,organizationIdentifier=VATDE-123456789,O=myorg,C=DE",
          null},
      {"multiple-ous",          "CN=multiple-ous1,OU=A12345,OU=54321,O=myorg,C=DE", null},
      {"fixed-partial-subject", "CN=fixed-partial-subject1",                       null},
      {"constant-ext",          "CN=constant-ext1,O=myorg,C=DE",                   null},
      {"max-time",              "CN=max-time1.myorg.org,O=myorg,C=DE",             null},
      {"subca",                 "CN=subca1,O=myorg,C=DE",                          null},
      {"rfc3739",               "CN=rfc3739.myorg.org,O=myorg,C=DE",
          "rfc3739.cbor"},
      {"othernames",            "CN=othernames.myorg.org,O=myorg,C=DE",
          "othernames.cbor"},
      {"rfc9608",               "CN=rfc9608.myorg.org,O=myorg,C=DE",               null}};

  private static CertFormat envFormat;

  private static CaH2TestEnv env;

  private static Ca ca;

  private static RequestorInfo requestor;

  private static IssuerInfo issuerInfo;

  private final CertFormat format;

  private final String profileName;

  private final String subject;

  private final String extensionsFile;

  public CertprofileQaH2Test(CertFormat format, String profileName, String subject,
                             String extensionsFile) {
    this.format = format;
    this.profileName = profileName;
    this.subject = subject;
    this.extensionsFile = extensionsFile;
  }

  @Parameterized.Parameters(name = "{0}-{1}")
  public static List<Object[]> cases() {
    List<Object[]> ret = new ArrayList<>();
    for (CertFormat format : CertFormat.values()) {
      for (String[] c : cases(format)) {
        ret.add(new Object[]{format, c[0], c[1], c[2]});
      }
    }
    return ret;
  }

  private static String[][] cases(CertFormat format) {
    return format == CertFormat.C509 ? C509_CASES : CASES;
  }

  private static synchronized void init(CertFormat format) throws Exception {
    if (format == envFormat) {
      return;
    }

    shutdown();
    env = new CaH2TestEnv(format);
    envFormat = format;
    CaManagerImpl caManager = env.caManager();
    for (String[] c : cases(format)) {
      caManager.addCertprofile(new CertprofileEntry(new NameId(null, c[0]), "xijson",
          Files.readString(profileFile(format, c[0]))));
      caManager.addCertprofileToCa(c[0], CaH2TestEnv.CA_NAME);
    }

    ca = caManager.getCaInstance(CaH2TestEnv.CA_NAME);
    requestor = new RequestorInfo.ByCaRequestorInfo(
        caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA));

    CaUris uris = caManager.getCa(CaH2TestEnv.CA_NAME).base().caUris();
    issuerInfo = new IssuerInfo(uris.cacertUris(), uris.ocspUris(), uris.crlUris(),
        uris.deltaCrlUris(), env.caCertVariant().getEncoded(), true);
  }

  @AfterClass
  public static void shutdown() {
    if (env != null) {
      env.close();
      env = null;
      envFormat = null;
    }
  }

  @Test
  public void issuedCertificatePassesTheQaCheck() throws Exception {
    init(format);

    byte[] profileBytes = Files.readAllBytes(profileFile(format, profileName));
    SubjectPublicKeyInfoVariant publicKey = CertFormatTests.newKey(format,
        keySpec(XijsonCertprofileType.parse(profileBytes).keyAlgorithms()));
    NameVariant requestedSubject = CertFormatTests.name(format, subject);
    ExtensionsVariant requestedExtensions = null;
    if (extensionsFile != null) {
      byte[] encoded = Files.readAllBytes(qaDir(format).resolve("extensions")
          .resolve(extensionsFile));
      requestedExtensions = format == CertFormat.C509
          ? ExtensionsVariant.ofC509(C509Extensions.parse(encoded))
          : ExtensionsVariant.ofX509(Extensions.fromEncoded(encoded));
    }

    ExtendedCertInfo certInfo = ca.generateCert(requestor,
        new CertTemplateData(requestedSubject, publicKey, null, null,
            requestedExtensions, profileName), null);

    byte[] cert = certInfo.cert().getEncodedCert();
    ValidationResult result = new CertprofileQa(format, profileBytes).checkCert(
        cert, issuerInfo, requestedSubject, publicKey, requestedExtensions);

    StringBuilder failures = new StringBuilder();
    for (ValidationIssue issue : result.getFailedValidationIssues()) {
      failures.append("\n  ").append(issue.getCode()).append(": ")
          .append(issue.getFailureMessage());
    }
    Assert.assertTrue("QA check of " + profileName + " failed:" + failures,
        result.isAllSuccessful());
  }

  private static Path qaDir(CertFormat format) {
    return Paths.get("../assemblies/xipki-qa/src/assembly/unfiltered/"
        + format.name().toLowerCase() + "/xipki-qa-cli/qa");
  }

  private static Path profileFile(CertFormat format, String name) {
    return qaDir(format).resolve("certprofile").resolve("certprofile-" + name + ".json");
  }

  /** P256 if allowed, else RSA2048, else the first allowed key type. */
  private static KeySpec keySpec(List<KeySpec> allowed) {
    if (allowed == null || allowed.isEmpty() || allowed.contains(KeySpec.P256)) {
      return KeySpec.P256;
    }
    return allowed.contains(KeySpec.RSA2048) ? KeySpec.RSA2048 : allowed.get(0);
  }

}
