// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.servlet;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.ocsp.OCSPResponse;
import org.xipki.asn1.ocsp.OCSPResponseStatus;
import org.xipki.asn1.ocsp.OcspCertStatus;
import org.xipki.asn1.ocsp.SingleResponse;
import org.xipki.c509.ocsp.C509BasicOCSPResponse;
import org.xipki.c509.ocsp.C509CertStatus;
import org.xipki.c509.ocsp.C509ErrorOCSPResponse;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.c509.ocsp.C509ResponseStatus;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.x509.OcspTestUtil;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.nio.file.Path;

/**
 * One responder answers X.509 and C509 OCSP requests: the type is determined by the content type,
 * or if not present, by the first byte of the request. The response cache is enabled.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspTypeH2Test {

  private static final String CT_X509 = "application/ocsp-request";

  private static final String CT_C509 = "application/c509-ocspreq+cbor";

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static X509Cert caCert;

  private static OcspServer server;

  private static HttpOcspServlet servlet;

  private static byte[] x509Request;

  private static byte[] c509Request;

  @BeforeClass
  public static void init() throws Exception {
    env = new CaH2TestEnv(true);
    caManager = env.caManager();
    caCert = env.caCert();
    caManager.addPublisher(new PublisherEntry(new NameId(null, "ocsp-publisher"), "ocsp",
        "datasource=ocsp,publish.goodcerts=true"));
    caManager.addPublisherToCa("ocsp-publisher", CaH2TestEnv.CA_NAME);

    Path cacheDb = env.newDatabase("ocsp-cache", "ocsp-cache-init.h2.sql");
    // unknownCertBehaviour: notIssued is the name used for C509, unknown for X.509
    server = newServer(env, OcspTestUtil.writeResponderConf(env.workDir(), env.ocspDbConf(),
        source(), "notIssued",
        ",\n  \"responseCache\": {\"validity\": \"1d\", \"datasource\": {\"name\": \"cache\","
            + " \"conf\": {\"file\": \"" + path(cacheDb) + "\"}}}"));
    servlet = new HttpOcspServlet(false, server);

    BigInteger serial = issue("type.example.org");
    x509Request = x509Request(serial);
    c509Request = c509Request(serial);
  }

  @AfterClass
  public static void shutdown() {
    if (server != null) {
      server.close();
    }
    if (env != null) {
      env.close();
    }
  }

  // ---------------------------------------------------------------- POST

  @Test
  public void postWithContentType() throws Exception {
    assertX509Good(post(CT_X509, x509Request));
    assertC509Good(post(CT_C509, c509Request));
    assertX509Good(post("Application/OCSP-Request", x509Request));
  }

  /** The content type takes precedence over the first byte. */
  @Test
  public void contentTypeTakesPrecedence() throws Exception {
    assertX509Error(OCSPResponseStatus.MALFORMED_REQUEST, post(CT_X509, c509Request));
    assertC509Error(C509ResponseStatus.malformedRequest, post(CT_C509, x509Request));
  }

  @Test
  public void postWithoutContentType() throws Exception {
    for (String contentType : new String[]{null, "", " "}) {
      assertX509Good(post(contentType, x509Request));
      assertC509Good(post(contentType, c509Request));
      // the content decides about the type of error responses, too
      assertX509Error(OCSPResponseStatus.MALFORMED_REQUEST,
          post(contentType, new byte[]{0x30, 1, 2}));
      assertC509Error(C509ResponseStatus.malformedRequest, post(contentType, new byte[]{1, 2, 3}));
      Assert.assertEquals(400, post(contentType, new byte[0]).status);
    }
  }

  @Test
  public void postWithOtherContentType() throws Exception {
    for (String contentType : new String[]{"application/octet-stream", "application/cbor"}) {
      Assert.assertEquals(415, post(contentType, x509Request).status);
      Assert.assertEquals(415, post(contentType, c509Request).status);
    }
  }

  // ---------------------------------------------------------------- GET

  /** There is no content in a GET request: the Content-Type is ignored. */
  @Test
  public void get() throws Exception {
    for (String contentType : new String[]{null, CT_X509, CT_C509, "text/plain"}) {
      assertX509Good(call("GET", "/" + Base64.encodeToString(x509Request), contentType, null));
      assertC509Good(call("GET", "/" + Base64.encodeToString(c509Request), contentType, null));
    }
  }

  // ---------------------------------------------------------------- others

  /** The cached response of one type is not returned for the other type. */
  @Test
  public void responseCache() throws Exception {
    for (boolean x509First : new boolean[]{true, false}) {
      BigInteger serial = issue("cache-" + x509First + ".example.org");
      byte[] x509Req = x509Request(serial);
      byte[] c509Req = c509Request(serial);

      byte[] x509Resp = x509First ? assertX509Good(post(CT_X509, x509Req)) : null;
      byte[] c509Resp = assertC509Good(post(CT_C509, c509Req));
      if (x509Resp == null) {
        x509Resp = assertX509Good(post(CT_X509, x509Req));
      }

      // both are from the cache
      Assert.assertArrayEquals(x509Resp, assertX509Good(post(CT_X509, x509Req)));
      Assert.assertArrayEquals(c509Resp, assertC509Good(post(CT_C509, c509Req)));
    }
  }

  /** The configuration notIssued of unknownCertBehaviour is the same as unknown. */
  @Test
  public void notIssuedCertificate() throws Exception {
    BigInteger serial = BigInteger.valueOf(0x8f01);
    SingleResponse resp = x509Response(post(CT_X509, x509Request(serial)));
    Assert.assertNotNull("revoked with time 0", resp.getCertStatus().getRevoked());
    Assert.assertEquals(C509CertStatus.Kind.NOT_ISSUED,
        c509Status(post(CT_C509, c509Request(serial))).kind());
  }

  /** The certificate of the responder is a C509 certificate. */
  @Test
  public void c509Responder() throws Exception {
    byte[] keystore = KeyUtil.generateC509KeyPair3(KeySpec.P256, keystoreParams()).keystore();
    try (OcspServer c509Server = newServer(env, OcspTestUtil.writeResponderConf(env.workDir(),
        env.ocspDbConf(), source(), "unknown", "", signer(keystore)))) {
      HttpOcspServlet c509Servlet = new HttpOcspServlet(false, c509Server);
      assertX509Error(OCSPResponseStatus.UNAUTHORIZED,
          call(c509Servlet, "POST", "/", CT_X509, x509Request));
      assertC509Good(call(c509Servlet, "POST", "/", CT_C509, c509Request));
    }
  }

  /** An issuer with a C509 certificate is unknown to X.509 requests. */
  @Test
  public void c509Issuer() throws Exception {
    CaH2TestEnv c509Env = new CaH2TestEnv(
        new CaH2TestEnv.Options().certFormat(CertFormat.C509).extraDatabases("ocsp"));
    byte[] keystore = KeyUtil.generateX509KeyPair3(KeySpec.P256, keystoreParams()).keystore();
    try (OcspServer c509Server = newServer(c509Env, OcspTestUtil.writeResponderConf(
        c509Env.workDir(), c509Env.caDbConf(), source().replace("xipki-db", "xipki-ca-db"),
        "unknown", "", signer(keystore)))) {
      HttpOcspServlet c509Servlet = new HttpOcspServlet(false, c509Server);
      BigInteger serial = BigInteger.ONE;
      // unknownIssuerBehaviour = malformedRequest
      assertX509Error(OCSPResponseStatus.MALFORMED_REQUEST,
          call(c509Servlet, "POST", "/", CT_X509, x509Request));
      // the issuer is known to C509 requests
      byte[] request = org.xipki.ocsp.server.c509.OcspTestUtil.request(
          c509Env.c509CaCert(), serial, null);
      Assert.assertEquals(C509CertStatus.Kind.NOT_ISSUED,
          c509Status(call(c509Servlet, "POST", "/", CT_C509, request)).kind());
    } finally {
      c509Env.close();
    }
  }

  // ---------------------------------------------------------------- helpers

  private static byte[] assertX509Good(HttpOcspServletH2Test.Resp resp) throws Exception {
    Assert.assertEquals(OcspCertStatus.GOOD, x509Response(resp).getCertStatus());
    return resp.body;
  }

  private static SingleResponse x509Response(HttpOcspServletH2Test.Resp resp) throws Exception {
    assertX509Error(OCSPResponseStatus.SUCCESSFUL, resp);
    return (SingleResponse) OCSPResponse.fromEncoded(resp.body).getBasicOCSPResponse()
        .getResponses().iterator().next();
  }

  private static void assertX509Error(
      OCSPResponseStatus expected, HttpOcspServletH2Test.Resp resp) throws Exception {
    Assert.assertEquals(200, resp.status);
    Assert.assertEquals("application/ocsp-response", resp.contentType);
    Assert.assertEquals(expected, OCSPResponse.fromEncoded(resp.body).getResponseStatus());
  }

  private static byte[] assertC509Good(HttpOcspServletH2Test.Resp resp) throws Exception {
    Assert.assertEquals(C509CertStatus.Kind.GOOD, c509Status(resp).kind());
    return resp.body;
  }

  private static C509CertStatus c509Status(HttpOcspServletH2Test.Resp resp) throws Exception {
    C509OCSPResponse parsed = c509Response(resp);
    Assert.assertEquals(C509OCSPResponse.Kind.BASIC, parsed.kind());
    return ((C509BasicOCSPResponse) parsed).responses().get(0).answers().get(0).status();
  }

  private static void assertC509Error(
      C509ResponseStatus expected, HttpOcspServletH2Test.Resp resp) throws Exception {
    Assert.assertEquals(expected, ((C509ErrorOCSPResponse) c509Response(resp)).status());
  }

  private static C509OCSPResponse c509Response(HttpOcspServletH2Test.Resp resp)
      throws Exception {
    Assert.assertEquals(200, resp.status);
    Assert.assertEquals("application/c509-ocspresp+cbor", resp.contentType);
    return C509OCSPResponse.parse(resp.body);
  }

  private static HttpOcspServletH2Test.Resp post(String contentType, byte[] body)
      throws Exception {
    return call("POST", "/", contentType, body);
  }

  private static HttpOcspServletH2Test.Resp call(
      String method, String path, String contentType, byte[] body) throws Exception {
    return call(servlet, method, path, contentType, body);
  }

  private static HttpOcspServletH2Test.Resp call(HttpOcspServlet servlet, String method,
      String path, String contentType, byte[] body) throws Exception {
    HttpOcspServletH2Test.Resp resp = new HttpOcspServletH2Test.Resp();
    servlet.service(new HttpOcspServletH2Test.Req(method, path, contentType, body), resp);
    return resp;
  }

  private static byte[] x509Request(BigInteger serial) throws Exception {
    return OcspTestUtil.request(OcspTestUtil.certId(caCert, serial));
  }

  private static byte[] c509Request(BigInteger serial) throws Exception {
    return org.xipki.ocsp.server.c509.OcspTestUtil.request(
        CertVariant.ofX509(caCert), serial, null);
  }

  private static BigInteger issue(String commonName) throws Exception {
    return X509Util.parseCert(caManager.generateKeyCert(CaH2TestEnv.CA_NAME,
        CaH2TestEnv.PROFILE_TLS, "CN=" + commonName + ",O=myorg,C=DE", null, null).cert())
        .serialNumber();
  }

  private static OcspServer newServer(CaH2TestEnv env, Path conf) throws Exception {
    OcspServer server = new OcspServer(env.workDir().toString());
    server.setSecurityFactory(env.securities().securityFactory());
    server.setConfFile(conf.toString());
    server.init(true);
    Assert.assertNotNull("responder1", server.getResponder("responder1"));
    return server;
  }

  private static KeystoreGenerationParameters keystoreParams() {
    return new KeystoreGenerationParameters("CHANGEIT".toCharArray());
  }

  private static String signer(byte[] keystore) {
    return "\"type\": \"pkcs12\",\n    \"key\": \"password=CHANGEIT,keystore=base64:"
        + Base64.encodeToString(keystore) + "\"";
  }

  private static String source() {
    return "{\"datasource\": \"ocspdb\", \"type\": \"xipki-db\", \"conf\": {}}";
  }

  private static String path(Path path) {
    return path.toAbsolutePath().toString().replace("\\", "/");
  }

}
