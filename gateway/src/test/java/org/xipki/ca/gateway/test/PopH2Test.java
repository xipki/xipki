// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.crmf.DhSigStatic;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.X509CertificationRequestInfo;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.KemChallengeStore;
import org.xipki.ca.gateway.KemPopHandler;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.gateway.rest.RestResponder;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.auth.SimpleRequestorAuthenticator;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.P12XdhMacSignerBuilder;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.Signer;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.http.HttpResponse;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Proof of possession of keys that cannot sign with the DH-based POP (X25519, the MAC key agreed
 * with the static DH key of the gateway). The gateway selects its key ({@link PopControl}) and
 * verifies the CSR ({@link GatewayUtil#verifyCsr}); enrollment via REST including the
 * endpoint {@code dh-pop-certs}. The KEM-based POP (kemc) is tested in the Kemc tests.
 *
 * @author Lijun Liao (xipki)
 */
public class PopH2Test {

  private static final String CT_PKCS10 = "application/pkcs10";

  private static GatewayTestEnv env;

  private static SecurityFactory securityFactory;

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv();
    securityFactory = env.ca().securities().securityFactory();
  }

  @AfterClass
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  // ---------------------------------------------------------------- DH

  @Test
  public void dhPopCertsAreAvailable() throws Exception {
    HttpResponse resp = service("GET", "/" + GatewayTestEnv.PROFILE_KEX + "/dh-pop-certs",
        null, null);
    Assert.assertEquals(200, resp.statusCode());
    X509Cert cert = X509Util.parseCerts(resp.body()).get(0);
    Assert.assertEquals(env.dhPopCert().x509(), cert);
  }

  @Test
  public void dhPopCertsWithoutDhKeyAtTheGateway() throws Exception {
    PopControl noKeys = new PopControl(new GatewayConf.PopControlConf(null, null), null);
    GatewayConf.CaProfilesControl caProfiles = new GatewayConf.CaProfilesControl(List.of(
        new GatewayConf.CaProfileConf("default", GatewayTestEnv.CA, GatewayTestEnv.PROFILE)));
    RestResponder responder = new RestResponder(CertFormat.X509, env.sdk(), securityFactory,
        new SimpleRequestorAuthenticator(), noKeys,
        caProfiles, null, new KemPopHandler(new KemChallengeStore(Duration.ofMinutes(5),
            Duration.ofMinutes(1), 10, Clock.systemUTC(), false)));
    HttpResponse resp = responder.service("/dh-pop-certs", null, new TestHttpRequest("GET"),
        new AuditEvent("test"));
    Assert.assertEquals(404, resp.statusCode());
  }

  @Test
  public void enrollWithDhPop() throws Exception {
    KeyPair kp = KeyUtil.generateKeyPair(KeySpec.X25519);
    X509CertificationRequest csr = dhCsr("CN=dhpop.example.org,O=myorg,C=DE", kp, env.dhPopCert());
    Assert.assertTrue(GatewayUtil.verifyCsr(csr, securityFactory, env.popControl()));

    X509Cert cert = enroll(csr);
    Assert.assertEquals(SubjectPublicKeyInfo.fromPublicKey(kp.getPublic()),
        cert.subjectPublicKeyInfo());
  }

  @Test
  public void dhPopWithUnknownGatewayKeyIsRejected() throws Exception {
    // the POP was computed against another static DH key
    KeyPair otherDh = KeyUtil.generateKeyPair(KeySpec.X25519);
    KeyPair issuer = KeyUtil.generateKeyPair(KeySpec.ED25519);
    Instant now = Instant.now();
    X509Cert otherCert = new X509Cert(new X509Certificate.V3CertBuilder(
        BigInteger.TEN, now,
        now.plus(1, ChronoUnit.DAYS), new X500Name("CN=other DH"),
        SubjectPublicKeyInfo.fromPublicKey(otherDh.getPublic()))
        .build(KeyUtil.getSigner(issuer.getPrivate(), issuer.getPublic()).contentSigner()));

    X509CertificationRequest csr = dhCsr("CN=dhpop-unknown.example.org,O=myorg,C=DE",
        KeyUtil.generateKeyPair(KeySpec.X25519), CertVariant.ofX509(otherCert));
    Assert.assertFalse(GatewayUtil.verifyCsr(csr, securityFactory, env.popControl()));
    assertNotEnrolled(csr);
  }

  @Test
  public void dhPopWithoutDhKeyAtTheGateway() throws Exception {
    X509CertificationRequest csr = dhCsr("CN=dhpop-nokey.example.org,O=myorg,C=DE",
        KeyUtil.generateKeyPair(KeySpec.X25519), env.dhPopCert());
    PopControl noKeys = new PopControl(new GatewayConf.PopControlConf(null, null), null);
    Assert.assertFalse(GatewayUtil.verifyCsr(csr, securityFactory, noKeys));
  }

  /** The DH-based POP with a subject key that is no X25519 key is a bad request, no error. */
  @Test
  public void dhPopWithUnsuitableSubjectKeyIsRejected() throws Exception {
    X509CertificationRequest csr = dhCsr("CN=dhpop-badkey.example.org,O=myorg,C=DE",
        KeyUtil.generateKeyPair(KeySpec.X25519), env.dhPopCert());
    for (KeySpec keySpec : new KeySpec[] {KeySpec.RSA2048, KeySpec.MLDSA44, KeySpec.P256}) {
      X509CertificationRequestInfo info = new X509CertificationRequestInfo(csr.getSubject(),
          SubjectPublicKeyInfo.fromPublicKey(KeyUtil.generateKeyPair(keySpec).getPublic()),
          new Attribute.Set0());
      assertBadPop(keySpec.name(), new X509CertificationRequest(info,
          csr.getSignatureAlgorithm(), csr.getSignature()));
    }
  }

  /** The issuer and serial number of the static DH key are optional in DhSigStatic. */
  @Test
  public void dhPopWithoutIssuerAndSerialNumberIsRejected() throws Exception {
    X509CertificationRequest csr = dhCsr("CN=dhpop-noisn.example.org,O=myorg,C=DE",
        KeyUtil.generateKeyPair(KeySpec.X25519), env.dhPopCert());
    byte[] hashValue = DhSigStatic.fromEncoded(csr.signature()).hashValue();
    assertBadPop("no issuer and serial number", new X509CertificationRequest(
        csr.getCertificationRequestInfo(), csr.getSignatureAlgorithm(),
        new DhSigStatic(hashValue).getEncoded()));
  }

  // ---------------------------------------------------------------- helpers

  private static void assertBadPop(String desc, X509CertificationRequest csr) throws Exception {
    Assert.assertFalse(desc, GatewayUtil.verifyCsr(csr, securityFactory, env.popControl()));
    HttpResponse resp = service("POST", "/" + GatewayTestEnv.PROFILE_KEX + "/enroll-cert",
        CT_PKCS10, csr.getEncoded());
    Assert.assertEquals(desc, 400, resp.statusCode());
  }

  /** CSR with DH-based POP: MAC with the key agreed with the given static DH key. */
  private static X509CertificationRequest dhCsr(String subject, KeyPair kp, CertVariant dhCert)
      throws Exception {
    ConcurrentSigner signer = new P12XdhMacSignerBuilder(dhCert, kp.getPrivate(),
        kp.getPublic()).createSigner(1);
    Signer signer0 = signer.borrowSigner();
    try {
      return new X509CertificationRequest.CsrBuilder(new X500Name(subject),
          SubjectPublicKeyInfo.fromPublicKey(kp.getPublic())).build(signer0.contentSigner());
    } finally {
      signer.requiteSigner(signer0);
    }
  }

  private static X509Cert enroll(X509CertificationRequest csr) throws Exception {
    HttpResponse resp = service("POST", "/" + GatewayTestEnv.PROFILE_KEX + "/enroll-cert",
        CT_PKCS10, csr.getEncoded());
    Assert.assertEquals(new String(resp.body() == null ? new byte[0] : resp.body(),
        StandardCharsets.UTF_8), 200, resp.statusCode());
    return X509Util.parseCert(resp.body());
  }

  private static void assertNotEnrolled(X509CertificationRequest csr) throws Exception {
    HttpResponse resp = service("POST", "/" + GatewayTestEnv.PROFILE_KEX + "/enroll-cert",
        CT_PKCS10, csr.getEncoded());
    Assert.assertNotEquals(200, resp.statusCode());
  }

  private static HttpResponse service(String method, String path, String contentType,
                                      byte[] body) {
    TestHttpRequest req = new TestHttpRequest(method).header("Authorization",
        GatewayTestEnv.basicAuth(GatewayTestEnv.USER, GatewayTestEnv.PASSWORD));
    if (contentType != null) {
      req.header("Content-Type", contentType);
    }
    return env.restResponder().service(path, body, req, new AuditEvent("test"));
  }

}
