// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.csr.C509CertificationRequestBuilder;
import org.xipki.c509.csr.C509TBSCertificationRequest;
import org.xipki.c509.name.C509Name;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.KemChallengeStore;
import org.xipki.ca.gateway.KemPopHandler;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.gateway.rest.RestResponder;
import org.xipki.ca.gateway.test.TestHttpRequest;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.crypto.ContentSigner;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.auth.SimpleRequestorAuthenticator;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.pkcs12.P12XdhMacSignerBuilder;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.Signer;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.http.HttpResponse;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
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

  private static final String CT_CSR = "application/cose-c509-pkcs10+cbor";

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
    Assert.assertEquals("application/cose-c509+cbor", resp.contentType());
    Assert.assertArrayEquals(env.dhPopCert().getEncoded(),
        CoseC509.parse(resp.body()).certificates().get(0).getEncoded());
  }

  @Test
  public void dhPopCertsWithoutDhKeyAtTheGateway() throws Exception {
    PopControl noKeys = new PopControl(new GatewayConf.PopControlConf(null, null), null);
    GatewayConf.CaProfilesControl caProfiles = new GatewayConf.CaProfilesControl(List.of(
        new GatewayConf.CaProfileConf("default", GatewayTestEnv.CA, GatewayTestEnv.PROFILE)));
    RestResponder responder = new RestResponder(CertFormat.C509, env.sdk(), securityFactory,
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
    C509CertificationRequest csr = dhCsr("CN=dhpop.example.org,O=myorg,C=DE", kp, env.dhPopCert());
    Assert.assertTrue(GatewayUtil.verifyCsr(csr, securityFactory, env.popControl()));

    C509Cert cert = enroll(csr);
    Assert.assertEquals(publicKey(kp),
        cert.subjectPublicKeyInfo());
  }

  @Test
  public void dhPopWithUnknownGatewayKeyIsRejected() throws Exception {
    // the POP was computed against another static DH key
    KeyPair otherDh = KeyUtil.generateKeyPair(KeySpec.X25519);
    C509Cert otherCert = GatewayTestEnv.newDhCert("CN=other DH", otherDh.getPublic());

    C509CertificationRequest csr = dhCsr("CN=dhpop-unknown.example.org,O=myorg,C=DE",
        KeyUtil.generateKeyPair(KeySpec.X25519), otherCert);
    Assert.assertFalse(GatewayUtil.verifyCsr(csr, securityFactory, env.popControl()));
    assertNotEnrolled(csr);
  }

  @Test
  public void dhPopWithoutDhKeyAtTheGateway() throws Exception {
    C509CertificationRequest csr = dhCsr("CN=dhpop-nokey.example.org,O=myorg,C=DE",
        KeyUtil.generateKeyPair(KeySpec.X25519), env.dhPopCert());
    PopControl noKeys = new PopControl(new GatewayConf.PopControlConf(null, null), null);
    Assert.assertFalse(GatewayUtil.verifyCsr(csr, securityFactory, noKeys));
  }

  /** The DH-based POP with a subject key that is no X25519 key is a bad request, no error. */
  @Test
  public void dhPopWithUnsuitableSubjectKeyIsRejected() throws Exception {
    C509CertificationRequest csr = dhCsr("CN=dhpop-badkey.example.org,O=myorg,C=DE",
        KeyUtil.generateKeyPair(KeySpec.X25519), env.dhPopCert());
    for (KeySpec keySpec : new KeySpec[] {KeySpec.RSA2048, KeySpec.MLDSA44, KeySpec.P256}) {
      C509TBSCertificationRequest body = new C509TBSCertificationRequest(csr.body().type(),
          csr.body().signatureAlgorithm(), csr.body().subject(),
          publicKey(KeyUtil.generateKeyPair(keySpec)), csr.body().attributes());
      C509CertificationRequest badCsr = new C509CertificationRequest(body, csr.signature());
      Assert.assertFalse(keySpec.name(),
          GatewayUtil.verifyCsr(badCsr, securityFactory, env.popControl()));
      HttpResponse resp = service("POST", "/" + GatewayTestEnv.PROFILE_KEX + "/enroll-cert",
          CT_CSR, badCsr.getEncoded());
      Assert.assertEquals(keySpec.name(), 400, resp.statusCode());
    }
  }

  // ---------------------------------------------------------------- helpers

  private static C509SubjectPublicKeyInfo publicKey(KeyPair kp) throws Exception {
    return KeyUtil.createC509SubjectPublicKeyInfo(kp.getPublic());
  }

  private static C509CertificationRequest newCsr(String subject, KeyPair kp,
                                                 ContentSigner signer) throws Exception {
    return C509CertificationRequestBuilder.of(new C509Name(subject), publicKey(kp))
        .build(signer);
  }

  /** CSR with DH-based POP: MAC with the key agreed with the given static DH key. */
  private static C509CertificationRequest dhCsr(String subject, KeyPair kp, C509Cert dhCert)
      throws Exception {
    ConcurrentSigner signer = new P12XdhMacSignerBuilder(
        CertVariant.ofC509(dhCert), kp.getPrivate(), kp.getPublic()).createSigner(1);
    Signer signer0 = signer.borrowSigner();
    try {
      return newCsr(subject, kp, signer0.contentSigner());
    } finally {
      signer.requiteSigner(signer0);
    }
  }

  private static C509Cert enroll(C509CertificationRequest csr) throws Exception {
    HttpResponse resp = service("POST", "/" + GatewayTestEnv.PROFILE_KEX + "/enroll-cert",
        CT_CSR, csr.getEncoded());
    Assert.assertEquals(new String(resp.body() == null ? new byte[0] : resp.body(),
        StandardCharsets.UTF_8), 200, resp.statusCode());
    return C509Util.parseCert(resp.body());
  }

  private static void assertNotEnrolled(C509CertificationRequest csr) throws Exception {
    HttpResponse resp = service("POST", "/" + GatewayTestEnv.PROFILE_KEX + "/enroll-cert",
        CT_CSR, csr.getEncoded());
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
