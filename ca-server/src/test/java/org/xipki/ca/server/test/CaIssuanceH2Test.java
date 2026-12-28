// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.Ca;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CertFormatTests.KeyAndSpki;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.misc.NameId;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Integration test of the certificate issuance rules of the CA (notBefore / notAfter,
 * public key checks, revoked CA) on in-memory H2 databases.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class CaIssuanceH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static final BigInteger RSA_E = BigInteger.valueOf(65537);

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static Ca ca;

  private static RequestorInfo requestor;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat);
    caManager = env.caManager();
    ca = caManager.getCaInstance(CA);
    NameId byCa = caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA);
    Assert.assertNotNull("requestor " + RequestorInfo.NAME_BY_CA, byCa);
    requestor = new RequestorInfo.ByCaRequestorInfo(byCa);
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void issueFromCsr() throws Exception {
    KeyAndSpki kp = CertFormatTests.newKeyPair(format);
    CertVariant cert = caManager.generateCertificate(CA, CaH2TestEnv.PROFILE_TLS,
        CertFormatTests.csr(format, "CN=csr.example.org,O=myorg,C=DE", kp.spki(), kp.keyPair()),
        null, null);
    Assert.assertEquals(format == CertFormat.C509, cert.hasC509());

    cert.verify(env.caCertVariant().publicKey());
    Assert.assertEquals(kp.spki(), cert.subjectPublicKeyInfo());
    Assert.assertEquals(env.caCertVariant().subject(), cert.issuer());
    Assert.assertNotNull(cert.authorityKeyId());
    Assert.assertArrayEquals(env.caCertVariant().subjectKeyId(), cert.authorityKeyId());
  }

  @Test
  public void csrWithInvalidSignatureIsRejected() throws Exception {
    KeyAndSpki kp = CertFormatTests.newKeyPair(format);
    KeyAndSpki other = CertFormatTests.newKeyPair(format);
    // the CSR contains the public key of kp, but is signed with the key of other
    byte[] csr = CertFormatTests.csr(format, "CN=pop.example.org,O=myorg,C=DE", kp.spki(),
        other.keyPair());

    Assert.assertThrows(CaMgmtException.class, () -> caManager.generateCertificate(
        CA, CaH2TestEnv.PROFILE_TLS, csr, null, null));
  }

  @Test
  public void requestedShortValidityIsKept() throws Exception {
    Instant notAfter = CaH2TestEnv.inDays(30);
    CertVariant cert = generate("short.example.org", newP256Key(), null, notAfter);
    Assert.assertEquals(notAfter, cert.notAfter());
  }

  @Test
  public void validityIsLimitedByTheProfile() throws Exception {
    // the profile tls-ec allows 5 years, the CA 10 years
    CertVariant cert = generate("long.example.org", newP256Key(), null,
                        CaH2TestEnv.inDays(20 * 365));
    Instant maxNotAfter = cert.notBefore().atZone(ZoneOffset.UTC).plusYears(5)
        .toInstant();
    Assert.assertFalse("notAfter after notBefore + 5y", cert.notAfter().isAfter(maxNotAfter));
    Assert.assertTrue("notAfter before notBefore + 5y - 1d",
        cert.notAfter().isAfter(maxNotAfter.minus(1, ChronoUnit.DAYS)));
  }

  @Test
  public void notBeforeInThePastIsCorrected() throws Exception {
    Instant start = Instant.now();
    CertVariant cert = generate("past.example.org", newP256Key(), CaH2TestEnv.inDays(-30), null);
    // at most 10 minutes in the past are allowed
    Assert.assertFalse("notBefore too early",
        cert.notBefore().isBefore(start.minus(Duration.ofMinutes(10)).minusSeconds(1)));
    Assert.assertFalse("notBefore before the CA's notBefore",
        cert.notBefore().isBefore(env.caCertVariant().notBefore()));
  }

  @Test
  public void keyAlgorithmNotAllowedByProfile() throws Exception {
    SubjectPublicKeyInfoVariant rsaKey = CertFormatTests.newKey(format, KeySpec.RSA2048);
    OperationException ex = Assert.assertThrows(OperationException.class,
        () -> generate("rsa.example.org", rsaKey, null, null));
    Assert.assertEquals(ErrorCode.BAD_CERT_TEMPLATE, ex.errorCode());
    Assert.assertFalse(messages(ex).contains("too weak"));
  }

  @Test
  public void rocaAffectedRsaKeyIsRejected() throws Exception {
    // A modulus which is a power of 65537 has the fingerprint of the keys affected by
    // ROCA (CVE-2017-15361): modulo each small prime, it is in the group generated by 65537.
    SubjectPublicKeyInfoVariant weakKey = rsaKey(RSA_E.pow(130));
    OperationException ex = Assert.assertThrows(OperationException.class,
        () -> generate("roca.example.org", weakKey, null, null));
    Assert.assertEquals(ErrorCode.BAD_CERT_TEMPLATE, ex.errorCode());
    Assert.assertTrue(messages(ex), messages(ex).contains("RSA public key is too weak"));
  }

  @Test
  public void unknownProfileIsRejected() {
    OperationException ex = Assert.assertThrows(OperationException.class,
        () -> ca.generateCert(requestor, new CertTemplateData(
            CertFormatTests.name(format, "CN=x.example.org"), newP256Key(), null, null, null,
            "unknown"), null));
    Assert.assertEquals(ErrorCode.UNKNOWN_CERT_PROFILE, ex.errorCode());
  }

  @Test
  public void subjectNotPermittedByProfile() {
    // the profile requires the commonName to be an FQDN
    OperationException ex = Assert.assertThrows(OperationException.class,
        () -> generate("not a domain", newP256Key(), null, null));
    Assert.assertEquals(ErrorCode.BAD_CERT_TEMPLATE, ex.errorCode());
  }

  @Test
  public void revokedCaDoesNotIssue() throws Exception {
    caManager.revokeCa(CA, new CertRevocationInfo(CrlReason.CERTIFICATE_HOLD));
    try {
      // the revocation is saved: it is still there after reloading the CA from the database
      caManager.restartCa(CA);
      ca = caManager.getCaInstance(CA);
      Assert.assertEquals(CrlReason.CERTIFICATE_HOLD,
          caManager.getCa(CA).base().revocationInfo().reason());

      OperationException ex = Assert.assertThrows(OperationException.class,
          () -> generate("revokedca.example.org", newP256Key(), null, null));
      Assert.assertEquals(ErrorCode.NOT_PERMITTED, ex.errorCode());
    } finally {
      caManager.unrevokeCa(CA);
    }

    caManager.restartCa(CA);
    ca = caManager.getCaInstance(CA);
    Assert.assertNull(caManager.getCa(CA).base().revocationInfo());

    // issuance works again after unrevoking
    generate("unrevokedca.example.org", newP256Key(), null, null);
  }

  @Test
  public void caRevocationIsAudited() throws Exception {
    RecordingAuditService.install();
    try {
      try {
        caManager.revokeCa(CA, new CertRevocationInfo(CrlReason.CERTIFICATE_HOLD));
      } finally {
        caManager.unrevokeCa(CA);
      }

      try {
        caManager.revokeCa(CA, new CertRevocationInfo(CrlReason.KEY_COMPROMISE));
      } finally {
        caManager.unrevokeCa(CA);
      }

      assertAudited(CaAuditConstants.TYPE_suspend_ca, 1, "certificateHold");
      assertAudited(CaAuditConstants.TYPE_revoke_ca, 1, "keyCompromise");
      assertAudited(CaAuditConstants.TYPE_unsuspend_ca, 2, null);
    } finally {
      RecordingAuditService.uninstall();
    }
  }

  /**
   * The SubjectAltName of the CA configured in its extraControl is the IssuerAltName of the
   * issued certificates (#404), e.g. for the Document Signer certificates of an IACA
   * (ISO/IEC 18013-5) without SubjectAltName.
   */
  @Test
  public void issuerAltNameFromExtraControl() throws Exception {
    String profileName = "tls-ian";
    String conf;
    try (InputStream is = CaIssuanceH2Test.class.getResourceAsStream(
        "/certprofile/certprofile-" + CaH2TestEnv.PROFILE_TLS + ".json")) {
      conf = new String(is.readAllBytes(), StandardCharsets.UTF_8);
    }
    conf = conf.replace("\"extensions\": [",
        "\"extensions\": [\n    {\"type\": \"IssuerAltName\", \"required\": true},");
    caManager.addCertprofile(new CertprofileEntry(new NameId(null, profileName), "xijson", conf));
    caManager.addCertprofileToCa(profileName, CA);

    try {
      // the CA certificate has no SubjectAltName
      Assert.assertNull(env.caCertVariant().getExtension(ExtensionID.subjectAlternativeName));
      OperationException ex = Assert.assertThrows(OperationException.class,
          () -> generate("noian.example.org", profileName));
      Assert.assertTrue(messages(ex),
          messages(ex).contains("could not add required extension IssuerAltName"));

      // invalid value is rejected
      Assert.assertThrows(CaMgmtException.class, () -> changeSubjectAltName("[unknown]x"));
      Assert.assertThrows(CaMgmtException.class, () -> changeSubjectAltName(" | "));

      changeSubjectAltName("[uri]https://iaca.example.org | [rfc822]pki@example.org");
      CertVariant cert = generate("ian.example.org", profileName);
      Assert.assertFalse(cert.getExtension(ExtensionID.issuerAltName).isCritical());
      Assert.assertEquals(List.of("https://iaca.example.org", "pki@example.org"),
          CertFormatTests.issuerAltNames(cert));
    } finally {
      changeSubjectAltName(null);
      // the profile is still referenced by the issued certificates
      caManager.removeCertprofileFromCa(profileName, CA);
    }

    // without the SAN in the extraControl
    Assert.assertNull(ca.caInfo().publicCaInfo().subjectAltName());
  }

  private static void changeSubjectAltName(String value) throws CaMgmtException {
    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, CA));
    change.setExtraControl(value == null ? CaManager.NULL
        : new ConfPairs(PublicCaInfo.EXTRA_CONTROL_SAN, value).getEncoded());
    caManager.changeCa(change);
    ca = caManager.getCaInstance(CA);
  }

  private CertVariant generate(String commonName, String profile) throws OperationException {
    CertTemplateData template = new CertTemplateData(
        CertFormatTests.name(format, "CN=" + commonName + ",O=myorg,C=DE"),
        newP256Key(), null, null, null, profile);
    return ca.generateCert(requestor, template, null).cert().cert();
  }

  private static void assertAudited(String eventType, int expectedCount, String expectedReason) {
    List<AuditEvent> events = RecordingAuditService.events(eventType);
    Assert.assertEquals("number of events " + eventType, expectedCount, events.size());
    for (AuditEvent event : events) {
      Assert.assertEquals(eventType + " status", AuditStatus.SUCCESSFUL, event.status());
      Assert.assertEquals(eventType + " CA serial", "0x01",
          RecordingAuditService.eventData(event, CaAuditConstants.NAME_serial));
      if (expectedReason != null) {
        Assert.assertEquals(eventType + " reason", expectedReason,
            RecordingAuditService.eventData(event, CaAuditConstants.NAME_reason));
      }
    }
  }

  private CertVariant generate(String commonName, SubjectPublicKeyInfoVariant publicKey,
                               Instant notBefore, Instant notAfter)
      throws OperationException {
    CertTemplateData template = new CertTemplateData(
        CertFormatTests.name(format, "CN=" + commonName + ",O=myorg,C=DE"),
        publicKey, notBefore, notAfter,
        null, CaH2TestEnv.PROFILE_TLS);
    ExtendedCertInfo certInfo = ca.generateCert(requestor, template, null);
    return certInfo.cert().cert();
  }

  private SubjectPublicKeyInfoVariant newP256Key() {
    return CertFormatTests.newKey(format, KeySpec.P256);
  }

  private SubjectPublicKeyInfoVariant rsaKey(BigInteger modulus) throws Exception {
    PublicKey key = KeyFactory.getInstance("RSA").generatePublic(
        new RSAPublicKeySpec(modulus, RSA_E));
    return CertFormatTests.publicKey(format, key);
  }

  /** All messages of the exception and its causes. */
  private static String messages(Throwable ex) {
    StringBuilder sb = new StringBuilder();
    for (Throwable t = ex; t != null; t = t.getCause()) {
      sb.append(t.getMessage()).append("; ");
    }
    return sb.toString();
  }

}
