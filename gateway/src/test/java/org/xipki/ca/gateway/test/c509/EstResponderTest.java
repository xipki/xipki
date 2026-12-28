// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.attr.C509Attributes;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.crl.C509CRLInfo;
import org.xipki.c509.crl.C509CertificateList;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.csr.C509TBSCertificationRequest;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.key.C509PEM;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.gateway.est.C509EstResponder;
import org.xipki.ca.gateway.test.TestHttpRequest;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.C509ServerKeyGenSubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstPublicKeyAlgorithm;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.util.C509Util;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.http.HttpResponse;

import java.nio.charset.StandardCharsets;

import static org.xipki.ca.gateway.test.c509.GatewayTestEnv.CA;
import static org.xipki.ca.gateway.test.c509.GatewayTestEnv.PASSWORD;
import static org.xipki.ca.gateway.test.c509.GatewayTestEnv.PROFILE;
import static org.xipki.ca.gateway.test.c509.GatewayTestEnv.USER;
import static org.xipki.ca.gateway.test.c509.GatewayTestEnv.basicAuth;
import static org.xipki.ca.gateway.test.c509.GatewayTestEnv.newCsr;

/**
 * Integration test of the EST API for C509 ({@link C509EstResponder}) against a real CA, see
 * {@link GatewayTestEnv}.
 *
 * @author Lijun Liao (xipki)
 */
public class EstResponderTest {

  private static final String CT_CSR = "application/cose-c509-pkcs10+cbor";

  private static final String CT_CERT = "application/cose-c509-cert+cbor";

  private static final String[] GET_COMMANDS = {
      "/caps", "/cacerts", "/csrattrs", "/crli", "/crl"};

  private static final String[] POST_COMMANDS = {
      "/simpleenroll", "/simplereenroll", "/serverkeygen", "/kemc"};

  private static GatewayTestEnv env;

  private static C509EstResponder responder;

  private static CaManagerImpl caManager;

  private static C509Cert caCert;

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv();
    responder = env.estResponder();
    caManager = env.ca().caManager();
    caCert = env.ca().c509CaCert();
  }

  @AfterClass
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void cacertsAsCoseC509() throws Exception {
    HttpResponse resp = get("/cacerts");
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/cose-c509+cbor", resp.contentType());
    Assert.assertTrue("base64", resp.isBase64());
    Assert.assertNotNull(CoseC509.parse(resp.body()));
  }

  @Test
  public void cacertsWithAccept() throws Exception {
    String set = "application/cose-c509+cbor";
    String chain = set + ";usage=chain";
    // the content type of the request is ignored
    Assert.assertEquals(set, service("/cacerts", null,
        req("GET").header("Content-Type", CT_CERT)).contentType());

    for (String accept : new String[]{"*/*", "application/*", set,
        "text/html, image/gif, */*; q=0.2", "*/*;q=0.1, " + set}) {
      Assert.assertEquals(accept, set, cacerts(accept).contentType());
    }
    for (String accept : new String[]{chain, "application/cose-c509+cbor; usage=chain",
        "Application/COSE-C509+cbor; usage=\"chain\"", set + ";q=0.5," + chain}) {
      HttpResponse resp = cacerts(accept);
      Assert.assertEquals(accept, chain, resp.contentType());
      Assert.assertNotNull(CoseC509.parse(resp.body()));
    }
    for (String accept : new String[]{CT_CERT, "*/*;q=0.1," + CT_CERT}) {
      HttpResponse resp = cacerts(accept);
      Assert.assertEquals(accept, CT_CERT, resp.contentType());
      Assert.assertArrayEquals(caCert.getEncoded(), resp.body());
    }
    for (String accept : new String[]{"text/plain", set + ";usage=other", set + ";q=0"}) {
      Assert.assertEquals(accept, 406, cacerts(accept).statusCode());
    }
  }

  @Test
  public void caps() {
    HttpResponse resp = get("/caps");
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("text/plain;charset=utf-8", resp.contentType());
    Assert.assertFalse(resp.isBase64());
    Assert.assertEquals("cacerts\r\ncrli\r\ncrl\r\ncsrattrs\r\nsimpleenroll\r\n"
        + "simplereenroll\r\nserverkeygen\r\nkemc\r\n",
        new String(resp.body(), StandardCharsets.US_ASCII));
  }

  @Test
  public void csrattrs() {
    HttpResponse resp = get("/csrattrs");
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/cose-c509-crtemplate+cbor", resp.contentType());
  }

  @Test
  public void crlAndCrlInfo() throws Exception {
    caManager.generateCrlOnDemand(CA);
    HttpResponse resp = get("/crl");
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/c509-crl+cbor", resp.contentType());
    C509CertificateList crl = C509CertificateList.parse(resp.body());
    Assert.assertTrue(crl.crlNumber() > 0);

    resp = get("/crli");
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/c509-crlinfo+cbor", resp.contentType());
    Assert.assertArrayEquals(C509CRLInfo.fromCRL(crl).getEncoded(), resp.body());
    Assert.assertEquals(crl.crlNumber(), C509CRLInfo.parse(resp.body()).crlNumber());
  }

  @Test
  public void crlWithParameters() throws Exception {
    caManager.generateCrlOnDemand(CA);
    long no1 = C509CertificateList.parse(get("/crl").body()).crlNumber();
    caManager.generateCrlOnDemand(CA);
    long no2 = C509CertificateList.parse(get("/crl").body()).crlNumber();
    Assert.assertTrue(no2 > no1);

    String dp = "http://example.org/" + CA + ".crl";
    for (long no : new long[]{no1, no2}) {
      Assert.assertEquals(no, C509CertificateList.parse(
          crl("/crl", Long.toString(no), null).body()).crlNumber());
      Assert.assertEquals(no, C509CRLInfo.parse(
          crl("/crli", Long.toString(no), dp).body()).crlNumber());
    }
    Assert.assertEquals(no2, C509CertificateList.parse(
        crl("/crl", null, dp).body()).crlNumber());

    for (String cmd : new String[]{"/crl", "/crli"}) {
      Assert.assertEquals(404, crl(cmd, "99999", null).statusCode());
      Assert.assertEquals(404, crl(cmd, "99999", dp).statusCode());
      Assert.assertEquals(404, crl(cmd, null, "http://example.org/other.crl").statusCode());
      for (String invalid : new String[]{"", "abc", "-1", "9223372036854775808"}) {
        Assert.assertEquals(invalid, 400, crl(cmd, invalid, null).statusCode());
      }
    }
  }

  /** A CA without CRL. */
  @Test
  public void noCrl() throws Exception {
    try (GatewayTestEnv env2 = new GatewayTestEnv()) {
      for (String cmd : new String[]{"/crl", "/crli"}) {
        Assert.assertEquals(404, env2.estResponder().service(cmd, null,
            new TestHttpRequest("GET").clientCert(env2.estClientCert()),
            new AuditEvent("test")).statusCode());
      }
    }
  }

  @Test
  public void simpleenroll() throws Exception {
    HttpResponse resp = enroll("/simpleenroll", "est-enroll.example.org");
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals(CT_CERT, resp.contentType());

    C509Cert cert = C509Util.parseCert(resp.body());
    Assert.assertEquals(caCert.subject(), cert.issuer());
    cert.verify(caCert.publicKey());
    Assert.assertNotNull("certificate in the CA", caManager.getCert(CA, cert.serialNumber()));
  }

  /** The old certificate is identified by the subject and the subjectAltName of the request. */
  @Test
  public void simplereenroll() throws Exception {
    C509Cert old = C509Util.parseCert(
        enroll("/simpleenroll", "est-reenroll.example.org").body());
    C509Extension san = old.getCert().extensions().get(ConstExtensionId.subjectAltName);
    Assert.assertNotNull("subjectAltName", san);

    byte[] csr = newCsr("CN=est-reenroll.example.org,O=myorg,C=DE", san);
    HttpResponse resp = service("/simplereenroll", csr, post(CT_CSR));
    Assert.assertEquals(200, resp.statusCode());
    C509Cert renewed = C509Util.parseCert(resp.body());
    Assert.assertEquals(old.subject(), renewed.subject());
    Assert.assertNotEquals(old.serialNumber(), renewed.serialNumber());
  }

  /** The extensions of the request are passed to the CA. */
  @Test
  public void extensionsOfTheCsrAreUsed() throws Exception {
    String cn = "est-extn.example.org";
    String otherName = "est-extn-other.example.org";
    byte[] csr = newCsr("CN=" + cn + ",O=myorg,C=DE",
        C509Extension.nonCritical(ConstExtensionId.subjectAltName, C509AltName.of(
            C509GeneralName.dns(cn), C509GeneralName.dns(otherName))));

    for (String cmd : new String[]{"/simpleenroll", "/serverkeygen"}) {
      HttpResponse resp = service(cmd, csr, post(CT_CSR));
      Assert.assertEquals(cmd, 200, resp.statusCode());
      Assert.assertTrue(cmd,
          new String(resp.body(), StandardCharsets.ISO_8859_1).contains(otherName));
    }
  }

  /** The errors returned by the CA are answered with the matching HTTP status. */
  @Test
  public void errorOfTheCaIsMapped() throws Exception {
    // UNKNOWN_CERT: no certificate to be renewed
    HttpResponse resp = service("/simplereenroll",
        newCsr("CN=est-no-old-cert.example.org,O=myorg,C=DE"), post(CT_CSR));
    Assert.assertEquals(400, resp.statusCode());
  }

  @Test
  public void enrollWithCaAndProfileInPath() throws Exception {
    // <CA name>/<profile>/<command>
    HttpResponse resp = enroll("/" + CA + "/" + PROFILE + "/simpleenroll",
        "est-path.example.org");
    Assert.assertEquals(200, resp.statusCode());
  }

  @Test
  public void serverkeygen() throws Exception {
    HttpResponse resp = enroll("/serverkeygen", "est-keygen.example.org");
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/cose-c509-pem+cbor", resp.contentType());
    Assert.assertTrue(resp.body().length > 0);
  }

  /** The key pair is generated with the algorithm in the request. */
  @Test
  public void serverkeygenWithAlgorithm() throws Exception {
    // the profile generates P-256 key pairs
    for (Integer alg : new Integer[]{null, ConstPublicKeyAlgorithm.ec_secp256r1}) {
      HttpResponse resp = service("/serverkeygen",
          newKeyGenCsr("est-keygen-" + alg + ".example.org", alg), post(CT_CSR));
      Assert.assertEquals(200, resp.statusCode());
      Assert.assertEquals(ConstPublicKeyAlgorithm.ec_secp256r1, C509PEM.parse(resp.body())
          .certificates().first().subjectPublicKey().algorithm());
    }

    for (int alg : new int[]{ConstPublicKeyAlgorithm.ec_secp384r1,
        ConstPublicKeyAlgorithm.rsaEncryption, 9999}) {
      Assert.assertEquals(400, service("/serverkeygen",
          newKeyGenCsr("est-keygen2.example.org", alg), post(CT_CSR)).statusCode());
    }
  }

  @Test
  public void serverKeyGenIsRejectedInOtherCommands() throws Exception {
    for (String cmd : new String[]{"/simpleenroll", "/simplereenroll"}) {
      Assert.assertEquals(400, service(cmd,
          newKeyGenCsr("est-keygen3.example.org", null), post(CT_CSR)).statusCode());
    }
  }

  /** All commands require a known TLS client certificate. */
  @Test
  public void missingCredentialsAreRejected() throws Exception {
    byte[] csr = newCsr("CN=x.example.org,O=myorg,C=DE");
    for (String cmd : GET_COMMANDS) {
      Assert.assertEquals(cmd, 401,
          service(cmd, null, new TestHttpRequest("GET")).statusCode());
      Assert.assertEquals(cmd, 401, service(cmd, null,
          new TestHttpRequest("GET").clientCert(env.unknownClientCert())).statusCode());
    }
    for (String cmd : POST_COMMANDS) {
      // HTTP basic authentication is not supported
      for (TestHttpRequest req : new TestHttpRequest[]{new TestHttpRequest("POST"),
          new TestHttpRequest("POST").clientCert(env.unknownClientCert()),
          new TestHttpRequest("POST").header("Authorization", basicAuth(USER, PASSWORD))}) {
        Assert.assertEquals(cmd, 401,
            service(cmd, csr, req.header("Content-Type", CT_CSR)).statusCode());
      }
    }
  }

  @Test
  public void wrongMethodIsRejected() throws Exception {
    for (String cmd : GET_COMMANDS) {
      HttpResponse resp = service(cmd, new byte[0], req("POST"));
      Assert.assertEquals(cmd, 405, resp.statusCode());
      Assert.assertEquals("GET", resp.headers().get("Allow").get(0));
    }
    for (String cmd : POST_COMMANDS) {
      HttpResponse resp = get(cmd);
      Assert.assertEquals(cmd, 405, resp.statusCode());
      Assert.assertEquals("POST", resp.headers().get("Allow").get(0));
    }
  }

  @Test
  public void enrollWithoutPermissionIsRejected() throws Exception {
    byte[] csr = newCsr("CN=x.example.org,O=myorg,C=DE");
    Assert.assertEquals(401, service("/simpleenroll", csr, new TestHttpRequest("POST")
        .clientCert(env.estClientCertNoEnroll())
        .header("Content-Type", CT_CSR)).statusCode());
    // the KEM challenge is only for requestors that may enroll
    Assert.assertEquals(401, service("/kemc", new byte[]{(byte) 0x82, 8, 0x40},
        new TestHttpRequest("POST").clientCert(env.estClientCertNoEnroll())
        .header("Content-Type", "application/cose-c509-pubkey+cbor")).statusCode());
    Assert.assertEquals(200, service("/cacerts", null, new TestHttpRequest("GET")
        .clientCert(env.estClientCertNoEnroll())).statusCode());
  }

  @Test
  public void subjectNotAllowedByProfileIsRejected() throws Exception {
    // the profile requires a FQDN as common name: a client error, not a server error
    HttpResponse resp = service("/simpleenroll", newCsr("CN=not a domain,O=myorg,C=DE"),
        post(CT_CSR));
    Assert.assertEquals(400, resp.statusCode());
  }

  @Test
  public void invalidCsrIsRejected() {
    HttpResponse resp = service("/simpleenroll", new byte[] {(byte) 0x84, 0x01},
        post(CT_CSR));
    Assert.assertEquals(400, resp.statusCode());
  }

  @Test
  public void wrongContentTypeIsRejected() throws Exception {
    HttpResponse resp = service("/simpleenroll", newCsr("CN=x.example.org,O=myorg,C=DE"),
        post("application/octet-stream"));
    Assert.assertEquals(415, resp.statusCode());
  }

  @Test
  public void unknownAliasAndCommandAreRejected() {
    Assert.assertEquals(404, get("/unknown-alias/cacerts").statusCode());
    Assert.assertEquals(404, get("/unknown-command").statusCode());
  }

  // ----- helpers -----

  private static HttpResponse enroll(String path, String commonName) throws Exception {
    return service(path, newCsr("CN=" + commonName + ",O=myorg,C=DE"), post(CT_CSR));
  }

  /** An unsigned request without public key, see {@link C509ServerKeyGenSubjectPublicKeyInfo}. */
  private static byte[] newKeyGenCsr(String commonName, Integer keyAlgorithm)
      throws Exception {
    return new C509CertificationRequest(new C509TBSCertificationRequest(
        C509TBSCertificationRequest.TYPE_NATIVE, ConstSignatureAlgorithm.unsigned,
        new C509Name("CN=" + commonName + ",O=myorg,C=DE"),
        new C509ServerKeyGenSubjectPublicKeyInfo(keyAlgorithm), C509Attributes.EMPTY),
        new BytesSignatureValue(new byte[0])).getEncoded();
  }

  private static HttpResponse cacerts(String accept) {
    return service("/cacerts", null, req("GET").header("Accept", accept));
  }

  private static HttpResponse crl(String path, String crlNumber, String crlDp) {
    TestHttpRequest req = req("GET");
    if (crlNumber != null) {
      req.parameter("crlnumber", crlNumber);
    }
    if (crlDp != null) {
      req.parameter("crldp", crlDp);
    }
    return service(path, null, req);
  }

  private static TestHttpRequest req(String method) {
    return new TestHttpRequest(method).clientCert(env.estClientCert());
  }

  private static TestHttpRequest post(String contentType) {
    return req("POST").header("Content-Type", contentType);
  }

  private static HttpResponse get(String path) {
    return service(path, null, req("GET"));
  }

  private static HttpResponse service(String path, byte[] body, TestHttpRequest req) {
    return responder.service(path, body, req, new AuditEvent("test"));
  }

}
