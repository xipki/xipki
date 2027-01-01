// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.servlet;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.asn1.x509.ExtendedKeyUsage;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.asn1.x509.id.KeyPurposeOIDs;
import org.xipki.c509.ext.C509ExtKeyUsageSyntax;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.registry.ConstExtendedKeyUsage;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.ca.sdk.EnrollCertsRequest;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.ErrorResponse;
import org.xipki.ca.sdk.NameType;
import org.xipki.ca.sdk.OldCertInfo;
import org.xipki.ca.sdk.PollCertRequest;
import org.xipki.ca.sdk.RevokeCertsRequest;
import org.xipki.ca.server.SdkResponder;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.ca.server.test.CertFormatTests;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;
import org.xipki.util.misc.NameId;
import org.xipki.util.misc.PemEncoder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The SDK interface of the CA ({@code CaHttpFilter.HttpRaServlet} with {@link SdkResponder}):
 * authentication of the requestor by the TLS client certificate, directly and behind a
 * reverse proxy, permissions, paths and the HTTP status codes of the errors.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class HttpRaServletH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static CaH2TestEnv env;

  /** Requestor with all permissions. */
  private static X509Cert fullCert;

  /** Requestor with only the permission to enroll. */
  private static X509Cert enrollOnlyCert;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat);
    CaManagerImpl caManager = env.caManager();
    fullCert = newCert();
    enrollOnlyCert = newCert();
    addRequestor(caManager, "ra-full", fullCert, PermissionConstants.ALL);
    addRequestor(caManager, "ra-enroll", enrollOnlyCert, PermissionConstants.ENROLL_CERT);
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  // ---------------------------------------------------------------- authentication

  @Test
  public void requestorIsAuthenticatedByTheClientCertificate() throws Exception {
    Resp resp = call("NO", req("GET", "/" + CA + "/cacert").cert(fullCert));
    Assert.assertEquals(200, resp.status);
    Assert.assertEquals("application/cbor", resp.contentType);
  }

  @Test
  public void withoutClientCertificate() throws Exception {
    assertError(401, ErrorCode.UNAUTHORIZED, call("NO", req("GET", "/" + CA + "/cacert")));
  }

  @Test
  public void noCaInformationBeforeAuthentication() throws Exception {
    // unknown CA, malformed body: without client certificate always 401
    assertError(401, ErrorCode.UNAUTHORIZED, call("NO", req("GET", "/unknown-ca/cacert")));
    assertError(401, ErrorCode.UNAUTHORIZED,
        call("NO", req("POST", "/-/revoke_cert").body(new byte[]{1, 2, 3})));
  }

  @Test
  public void unknownClientCertificate() throws Exception {
    assertError(401, ErrorCode.NOT_PERMITTED,
        call("NO", req("GET", "/" + CA + "/cacert").cert(newCert())));
  }

  @Test
  public void proxyHeadersAreIgnoredWithoutReverseProxyMode() throws Exception {
    // a client must not be able to authenticate itself with the headers of a reverse proxy
    Req req = req("GET", "/" + CA + "/cacert")
        .header("SSL_CLIENT_VERIFY", "SUCCESS")
        .header("SSL_CLIENT_CERT", pem(fullCert));
    assertError(401, ErrorCode.UNAUTHORIZED, call("NO", req));
  }

  @Test
  public void behindReverseProxy() throws Exception {
    // PEM as sent by Apache
    Assert.assertEquals(200, call("APACHE", req("GET", "/" + CA + "/cacert")
        .header("SSL_CLIENT_VERIFY", "SUCCESS")
        .header("SSL_CLIENT_CERT", pem(fullCert))).status);

    // URL-encoded PEM as sent by nginx ($ssl_client_escaped_cert)
    Assert.assertEquals(200, call("NGINX", req("GET", "/" + CA + "/cacert")
        .header("SSL_CLIENT_VERIFY", "SUCCESS")
        .header("SSL_CLIENT_CERT", URLEncoder.encode(pem(fullCert), StandardCharsets.UTF_8)))
        .status);

    // verification of the client certificate failed at the proxy
    assertError(401, ErrorCode.UNAUTHORIZED, call("APACHE", req("GET", "/" + CA + "/cacert")
        .header("SSL_CLIENT_VERIFY", "FAILED:certificate expired")
        .header("SSL_CLIENT_CERT", pem(fullCert))));

    // the TLS client certificate of the connection (the proxy's) is not used
    assertError(401, ErrorCode.UNAUTHORIZED,
        call("APACHE", req("GET", "/" + CA + "/cacert").cert(fullCert)));
  }

  // ---------------------------------------------------------------- permissions

  @Test
  public void missingPermission() throws Exception {
    RevokeCertsRequest revoke = new RevokeCertsRequest(null,
        new NameType(env.caCertVariant().subject()), null, new RevokeCertsRequest.Entry[]{
            new RevokeCertsRequest.Entry(BigInteger.ONE, CrlReason.KEY_COMPROMISE, null)});
    byte[] body = revoke.encode();

    assertError(401, ErrorCode.NOT_PERMITTED,
        call("NO", req("POST", "/-/revoke_cert").cert(enrollOnlyCert).body(body)));
    // with the permission: the request is processed, the certificate is unknown
    Resp resp = call("NO", req("POST", "/-/revoke_cert").cert(fullCert).body(body));
    Assert.assertEquals(200, resp.status);
  }

  // ---------------------------------------------------------------- paths and errors

  @Test
  public void pathsAndMethods() throws Exception {
    assertError(404, ErrorCode.PATH_NOT_FOUND,
        call("NO", req("GET", "/unknown-ca/cacert").cert(fullCert)));
    assertError(404, ErrorCode.PATH_NOT_FOUND, call("NO", req("GET", "/" + CA).cert(fullCert)));
    assertError(404, ErrorCode.PATH_NOT_FOUND,
        call("NO", req("GET", "/" + CA + "/").cert(fullCert)));
    Assert.assertEquals(405, call("NO", req("PUT", "/" + CA + "/cacert").cert(fullCert)).status);
  }

  @Test
  public void malformedRequestIsBadRequest() throws Exception {
    assertError(400, ErrorCode.BAD_REQUEST, call("NO",
        req("POST", "/-/revoke_cert").cert(fullCert).body(new byte[]{1, 2, 3})));
  }

  // ---------------------------------------------------------------- re-enrollment

  /** Same subject, no SubjectAltName in the request: the old one is taken over. */
  @Test
  public void reenrollKeepsTheSubjectAltName() throws Exception {
    CertVariant oldCert = enroll("enroll", "reenroll-san.example.org", null,
        san("alt1.example.org"));
    assertSan(oldCert, "reenroll-san.example.org", "alt1.example.org");

    // with the subject in the request, and with the subject of the old certificate
    assertSan(enroll("reenroll", "reenroll-san.example.org", oldCert),
        "reenroll-san.example.org", "alt1.example.org");
    assertSan(enroll("reenroll", null, oldCert),
        "reenroll-san.example.org", "alt1.example.org");
  }

  /** The SubjectAltName in the request takes precedence over the old one. */
  @Test
  public void reenrollWithNewSubjectAltName() throws Exception {
    CertVariant oldCert = enroll("enroll", "reenroll-newsan.example.org", null,
        san("alt1.example.org"));
    assertSan(enroll("reenroll", null, oldCert, san("alt2.example.org")),
        "reenroll-newsan.example.org", "alt2.example.org");
  }

  /** The old SubjectAltName belongs to the old subject. */
  @Test
  public void reenrollWithNewSubjectDropsTheSubjectAltName() throws Exception {
    CertVariant oldCert = enroll("enroll", "reenroll-old.example.org", null,
        san("alt1.example.org"), clientAuth());
    CertVariant renewed = enroll("reenroll", "reenroll-new.example.org", oldCert);
    assertSan(renewed, "reenroll-new.example.org");
    // the other extensions are taken over
    Assert.assertTrue(hasClientAuth(renewed));
  }

  /** The profile has the optional usage clientAuth: it is kept if the old certificate has it. */
  @Test
  public void reenrollKeepsTheOptionalKeyUsage() throws Exception {
    CertVariant with = enroll("enroll", "reenroll-eku1.example.org", null, clientAuth());
    Assert.assertTrue(hasClientAuth(with));
    Assert.assertTrue(hasClientAuth(enroll("reenroll", null, with)));

    CertVariant without = enroll("enroll", "reenroll-eku2.example.org", null);
    Assert.assertFalse(hasClientAuth(without));
    Assert.assertFalse(hasClientAuth(enroll("reenroll", null, without)));
  }

  /** Nothing can be taken over from an old certificate without extensions (only in X.509). */
  @Test
  public void reenrollOfCertificateWithoutExtensions() throws Exception {
    Assume.assumeTrue(format == CertFormat.X509);
    CertVariant oldCert = enroll("enroll", "reenroll-noextn.example.org", null);
    org.xipki.asn1.x509.X509Certificate cert = oldCert.x509().getCert();
    X509TBSCertificate tbs = cert.getTBSCertificate();
    X509TBSCertificate newTbs = new X509TBSCertificate(2, tbs.getSerialNumber(),
        tbs.getSignature(), tbs.getIssuer(), tbs.getValidity(), tbs.getSubject(),
        tbs.getSubjectPublicKeyInfo(), null);
    byte[] noExtnCert = new org.xipki.asn1.x509.X509Certificate(newTbs,
        cert.getSignatureAlgorithm(), cert.getSignature()).getEncoded();

    try (Connection conn = env.caDatasource().getConnection();
         PreparedStatement ps = conn.prepareStatement("UPDATE CERT SET CERT=? WHERE SN=?")) {
      ps.setString(1, Base64.encodeToString(noExtnCert));
      ps.setString(2, oldCert.serialNumber().toString(16));
      Assert.assertEquals("updated rows", 1, ps.executeUpdate());
    }

    assertSan(enroll("reenroll", null, oldCert), "reenroll-noextn.example.org");
  }

  // ---------------------------------------------------------------- checks of the request

  /** No certificate which ends before it begins. */
  @Test
  public void notAfterMustBeAfterNotBefore() throws Exception {
    EnrollCertsRequest.Entry entry = entry("not-after.example.org");
    entry.setNotAfter(Instant.now().minus(1, ChronoUnit.DAYS));
    EnrollOrPollCertsResponse.Entry result = single(send(CA, "enroll", request(entry).encode()));
    Assert.assertNull("certificate", result.cert());
    Assert.assertEquals(ErrorCode.BAD_CERT_TEMPLATE.code(), result.error().code());
  }

  /** Cross certificates need the permission ENROLL_CROSS, and the command enroll_cross. */
  @Test
  public void crossProfileOnlyForEnrollCross() throws Exception {
    CertVariant oldCert = enroll("enroll", "cross-old.example.org", null);
    String conf = Files.readString(Paths.get("../assemblies/xipki-qa/src/assembly/unfiltered/"
        + format.name().toLowerCase(Locale.ROOT)
        + "/xipki-qa-cli/qa/certprofile/certprofile-cross.json"));
    env.caManager().addCertprofile(
        new CertprofileEntry(new NameId(null, "cross"), "xijson", conf));
    env.caManager().addCertprofileToCa("cross", CA);

    for (String command : new String[]{"enroll", "reenroll"}) {
      EnrollCertsRequest.Entry entry = entry("cross.example.org");
      entry.setCertprofile("cross");
      if (command.equals("reenroll")) {
        entry.setOldCertInfo(oldCertInfo(oldCert));
      }
      Resp resp = send(CA, command, request(entry).encode());
      assertError(400, ErrorCode.BAD_CERT_TEMPLATE, resp);
    }
  }

  /** Without them the certificate could not be confirmed. */
  @Test
  public void explicitConfirmNeedsTransactionIdAndCertReqId() throws Exception {
    EnrollCertsRequest request = request(entry("confirm.example.org"));
    request.setExplicitConfirm(true);
    assertError(400, ErrorCode.BAD_REQUEST, send(CA, "enroll", request.encode()));

    EnrollCertsRequest.Entry entry = entry("confirm.example.org");
    entry.setCertReqId(null);
    request = request(entry);
    request.setTransactionId("tid-confirm");
    request.setExplicitConfirm(true);
    assertError(400, ErrorCode.BAD_REQUEST, send(CA, "enroll", request.encode()));

    entry.setCertReqId(BigInteger.ONE);
    Assert.assertNotNull(single(send(CA, "enroll", request.encode())).cert());
  }

  /** Only certificates of the CA in the request are returned. */
  @Test
  public void pollReturnsOnlyCertificatesOfTheCa() throws Exception {
    String otherCa = "otherca";
    CertVariant otherCaCert = env.caManager().generateRootCa(
        CaH2TestEnv.newCaEntry(otherCa, format), "rootca", "CN=" + otherCa + ",O=myorg,C=DE",
        null, "1", null, null);
    env.caManager().addRequestorToCa(new CaHasRequestorEntry(new NameId(null, "ra-full"),
        new Permissions(PermissionConstants.ALL), List.of("all")), otherCa);

    EnrollCertsRequest request = request(entry("poll.example.org"));
    request.setTransactionId("tid-poll");
    byte[] cert = single(send(CA, "enroll", request.encode())).cert();

    PollCertRequest.Entry[] entries = {new PollCertRequest.Entry(BigInteger.ONE,
        new NameType(CertFormatTests.name(format, "CN=poll.example.org,O=myorg,C=DE")))};
    Assert.assertArrayEquals(cert, single(send(CA, "poll_cert", new PollCertRequest(null,
        new NameType(env.caCertVariant().subject()), null, "tid-poll", entries).encode())).cert());

    EnrollOrPollCertsResponse.Entry result = single(send(otherCa, "poll_cert",
        new PollCertRequest(null, new NameType(otherCaCert.subject()), null, "tid-poll",
            entries).encode()));
    Assert.assertNull("certificate of the other CA", result.cert());
    Assert.assertEquals(ErrorCode.UNKNOWN_CERT.code(), result.error().code());
  }

  /** An entry with the profile tls-ec, the key is generated by the CA. */
  private EnrollCertsRequest.Entry entry(String commonName) throws Exception {
    EnrollCertsRequest.Entry entry = new EnrollCertsRequest.Entry();
    entry.setCertReqId(BigInteger.ONE);
    entry.setCertprofile(CaH2TestEnv.PROFILE_TLS);
    entry.setSubject(new NameType(
        CertFormatTests.name(format, "CN=" + commonName + ",O=myorg,C=DE")));
    return entry;
  }

  private static EnrollCertsRequest request(EnrollCertsRequest.Entry entry) {
    EnrollCertsRequest request = new EnrollCertsRequest();
    request.setEntries(new EnrollCertsRequest.Entry[]{entry});
    return request;
  }

  private static OldCertInfo oldCertInfo(CertVariant oldCert) {
    return new OldCertInfo(false, new OldCertInfo.ByIssuerAndSerial(
        new NameType(env.caCertVariant().subject()), oldCert.serialNumber()));
  }

  private static Resp send(String ca, String command, byte[] body) throws Exception {
    return call("NO", req("POST", "/" + ca + "/" + command).cert(fullCert).body(body));
  }

  private static EnrollOrPollCertsResponse.Entry single(Resp resp) throws Exception {
    Assert.assertEquals("HTTP status", 200, resp.status);
    EnrollOrPollCertsResponse.Entry[] entries =
        EnrollOrPollCertsResponse.decode(resp.body).entries();
    Assert.assertEquals(1, entries.length);
    return entries[0];
  }

  /**
   * Enrolls or re-enrolls a certificate whose key is generated by the CA.
   * @param commonName {@code null} for a request without subject.
   * @param oldCert {@code null} for the command enroll.
   */
  private CertVariant enroll(String command, String commonName, CertVariant oldCert,
                             ExtensionVariant... extensions) throws Exception {
    EnrollCertsRequest.Entry entry = new EnrollCertsRequest.Entry();
    entry.setCertReqId(BigInteger.ONE);
    entry.setCertprofile(CaH2TestEnv.PROFILE_TLS);
    if (commonName != null) {
      entry.setSubject(new NameType(
          CertFormatTests.name(format, "CN=" + commonName + ",O=myorg,C=DE")));
    }

    if (extensions.length > 0) {
      ExtensionsVariant extns = ExtensionsVariant.of(format, List.of(extensions));
      if (format == CertFormat.C509) {
        entry.extensions(extns.c509());
      } else {
        entry.extensions(extns.x509());
      }
    }

    if (oldCert != null) {
      entry.setOldCertInfo(oldCertInfo(oldCert));
    }

    EnrollCertsRequest request = new EnrollCertsRequest();
    request.setEntries(new EnrollCertsRequest.Entry[]{entry});
    Resp resp = call("NO",
        req("POST", "/" + CA + "/" + command).cert(fullCert).body(request.encode()));
    Assert.assertEquals("HTTP status", 200, resp.status);
    EnrollOrPollCertsResponse.Entry issued =
        EnrollOrPollCertsResponse.decode(resp.body).entries()[0];
    Assert.assertNull(String.valueOf(issued.error()), issued.error());
    return CertUtil.parseCert(issued.cert());
  }

  private ExtensionVariant san(String dnsName) throws Exception {
    List<String> names = List.of("[2]" + dnsName);
    return format == CertFormat.C509
        ? ExtensionVariant.ofC509(C509Util.createExtnSubjectAltName(names, false))
        : ExtensionVariant.ofX509(X509Util.createExtnSubjectAltName(names, false));
  }

  private ExtensionVariant clientAuth() {
    return format == CertFormat.C509
        ? ExtensionVariant.ofC509(C509Extension.nonCritical(ConstExtensionId.extKeyUsage,
            new C509ExtKeyUsageSyntax(ConstExtendedKeyUsage.clientAuth)))
        : ExtensionVariant.ofX509(Extension.ofExtendedKeyUsage(false,
            new ExtendedKeyUsage(KeyPurposeOIDs.id_kp_clientAuth)));
  }

  private static boolean hasClientAuth(CertVariant cert) {
    return cert.getExtension(ExtensionID.extendedKeyUsage)
        .hasExtKeyUsage(ExtendedKeyUsageID.clientAuth);
  }

  private static void assertSan(CertVariant cert, String... expected) throws Exception {
    Assert.assertEquals(Set.of(expected), new HashSet<>(CertFormatTests.subjectAltNames(cert)));
  }

  // ---------------------------------------------------------------- helpers

  private static void addRequestor(CaManagerImpl caManager, String name, X509Cert cert,
                                   int permissions) throws Exception {
    NameId ident = new NameId(null, name);
    caManager.addRequestor(new RequestorEntry(ident, RequestorEntry.TYPE_CERT, pem(cert)));
    caManager.addRequestorToCa(new CaHasRequestorEntry(ident, new Permissions(permissions),
        List.of("all")), CA);
  }

  private static String pem(X509Cert cert) {
    return new String(PemEncoder.encode(cert.getEncoded(), PemEncoder.PemLabel.CERTIFICATE),
        StandardCharsets.US_ASCII);
  }

  private static X509Cert newCert() throws Exception {
    char[] password = "CHANGEIT".toCharArray();
    byte[] keystore = KeyUtil.generateX509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters(password)).keystore();
    try (InputStream in = new ByteArrayInputStream(keystore)) {
      return KeypairWithCert.fromPKCS12Keystore(in, password, null, password,
          (CertVariant) null).certChain()[0].x509();
    }
  }

  private static void assertError(int httpStatus, ErrorCode code, Resp resp) throws Exception {
    Assert.assertEquals("HTTP status", httpStatus, resp.status);
    ErrorResponse error = ErrorResponse.decode(resp.body);
    Assert.assertEquals(error.message(), code, error.code());
  }

  /** Calls the HttpRaServlet with the given reverse proxy mode. */
  private static Resp call(String reverseProxyMode, Req req) throws Exception {
    SdkResponder responder = new SdkResponder(reverseProxyMode, env.caManager());
    Class<?> clazz = Class.forName(CaHttpFilter.class.getName() + "$HttpRaServlet");
    Constructor<?> constructor = clazz.getDeclaredConstructor(boolean.class, SdkResponder.class);
    constructor.setAccessible(true);
    Object servlet = constructor.newInstance(false, responder);
    Method service = clazz.getDeclaredMethod("service", XiHttpRequest.class,
        XiHttpResponse.class);
    service.setAccessible(true);
    Resp resp = new Resp();
    service.invoke(servlet, req, resp);
    return resp;
  }

  private static Req req(String method, String path) {
    return new Req(method, path);
  }

  private static final class Req implements XiHttpRequest {

    private final String method;

    private final Map<String, String> headers = new HashMap<>();

    private final Map<String, Object> attributes = new HashMap<>();

    private X509Certificate[] certs;

    private byte[] body = new byte[0];

    Req(String method, String path) {
      this.method = method;
      attributes.put(HttpConstants.ATTR_XIPKI_PATH, path);
    }

    Req header(String name, String value) {
      headers.put(name.toLowerCase(Locale.ROOT), value);
      return this;
    }

    Req cert(X509Cert cert) throws Exception {
      certs = new X509Certificate[]{(X509Certificate) CertificateFactory.getInstance("X.509")
          .generateCertificate(new ByteArrayInputStream(cert.getEncoded()))};
      return this;
    }

    Req body(byte[] body) {
      this.body = body;
      return this;
    }

    @Override
    public String getHeader(String headerName) {
      return headers.get(headerName.toLowerCase(Locale.ROOT));
    }

    @Override
    public String getParameter(String paramName) {
      return null;
    }

    @Override
    public String getMethod() {
      return method;
    }

    @Override
    public String getServletPath() {
      return "";
    }

    @Override
    public String getContentType() {
      return "application/cbor";
    }

    @Override
    public Object getAttribute(String name) {
      return attributes.get(name);
    }

    @Override
    public String getRequestURI() {
      return (String) attributes.get(HttpConstants.ATTR_XIPKI_PATH);
    }

    @Override
    public InputStream getInputStream() {
      return new ByteArrayInputStream(body);
    }

    @Override
    public void setAttribute(String name, String value) {
      attributes.put(name, value);
    }

    @Override
    public String getContextPath() {
      return "";
    }

    @Override
    public Certificate[] getCertificateChain() {
      return certs;
    }

  }

  private static final class Resp implements XiHttpResponse {

    private int status = 200;

    private String contentType;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    private byte[] body = new byte[0];

    @Override
    public void setStatus(int sc) {
      this.status = sc;
    }

    @Override
    public void sendError(int sc) {
      this.status = sc;
    }

    @Override
    public void setContentType(String type) {
      this.contentType = type;
    }

    @Override
    public void addHeader(String name, String value) {
    }

    @Override
    public void setHeader(String name, String value) {
    }

    @Override
    public void setContentLength(int len) {
    }

    @Override
    public OutputStream getOutputStream() {
      return new OutputStream() {
        @Override
        public void write(int b) {
          out.write(b);
          body = out.toByteArray();
        }

        @Override
        public void write(byte[] b, int off, int len) {
          out.write(b, off, len);
          body = out.toByteArray();
        }
      };
    }

  }

}
