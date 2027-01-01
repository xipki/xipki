// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.AcmeDataSource;
import org.xipki.ca.gateway.acme.AcmeOrder;
import org.xipki.ca.gateway.acme.AcmeRepo;
import org.xipki.ca.gateway.acme.type.CertReqMeta;
import org.xipki.ca.gateway.acme.x509.X509AcmeHttpServlet;
import org.xipki.ca.gateway.acme.x509.X509AcmeResponder;
import org.xipki.ca.gateway.acme.x509.X509CsrVerifier;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Pack;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.XiHttpResponse;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import static org.xipki.ca.gateway.test.X509AcmeTestClient.b64;
import static org.xipki.ca.gateway.test.X509AcmeTestClient.header;
import static org.xipki.ca.gateway.test.X509AcmeTestClient.json;

/**
 * Integration test of the ACME server ({@link X509AcmeResponder}, RFC 8555) against a real CA, see
 * {@link GatewayTestEnv}. The ACME data is stored in an in-memory H2 database, and the dns-01
 * challenges are answered by {@link FakeDnsServer}.
 *
 * @author Lijun Liao (xipki)
 */
public class X509AcmeResponderTest {

  private static final String HOST = "acme.example.org";

  private static final String BASE_URL = "https://" + HOST + "/acme/";

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/shared/" +
      "xipki-mgmt-cli/xipki/sql/h2/acme-init.h2.sql";

  private static final String ERR_PREFIX = "urn:ietf:params:acme:error:";

  private static final long WAIT_MS = 20_000;

  private static GatewayTestEnv env;

  private static FakeDnsServer dns;

  private static DataSourceWrapper acmeDatasource;

  private static X509AcmeResponder responder;

  private static final List<DataSourceWrapper> extraDatasources = new ArrayList<>();

  private static CaManagerImpl caManager;

  private static X509Cert caCert;

  /** Whether the orders are written to the database after the verification of a CSR. */
  private static volatile boolean writeToDbWhileFinalizing;

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv();
    caManager = env.ca().caManager();
    caCert = env.ca().caCert();
    dns = new FakeDnsServer();
    responder = newResponder("");
  }

  /**
   * Creates and starts a responder with its own ACME database.
   *
   * @param extraConf additional fields of the ACME configuration, each followed by a comma.
   */
  private static X509AcmeResponder newResponder(String extraConf) throws Exception {
    X509AcmeResponder ret = newStoppedResponder(extraConf);
    ret.start();
    return ret;
  }

  /** As {@link #newResponder}, but not started: the challenges are not validated. */
  private static X509AcmeResponder newStoppedResponder(String extraConf) throws Exception {
    Path workDir = Files.createTempDirectory("xipki-acme-test");
    Path dbConf = workDir.resolve("acme-db.properties");
    Files.writeString(dbConf, "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:acme_" + UUID.randomUUID().toString().replace("-", "")
        + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n");
    ConfigurableProperties props = new ConfigurableProperties();
    try (InputStream in = Files.newInputStream(dbConf)) {
      props.load(in);
    }
    DataSourceWrapper ds = new DataSourceFactory().createDataSource("acme-test", props);
    if (acmeDatasource == null) {
      acmeDatasource = ds;
    } else {
      extraDatasources.add(ds);
    }
    ScriptRunner.runScript(ds, Paths.get(SQL_SCRIPT).toString(),
        workDir.resolve("acme-init.log"), workDir.resolve("acme-init.error.log"));

    String conf = "{\n"
        + extraConf
        + "  \"baseUrl\": \"" + BASE_URL + "\",\n"
        + "  \"dbConf\": \"" + dbConf.toAbsolutePath().toString().replace("\\", "/") + "\",\n"
        + "  \"syncDbSeconds\": 1,\n"
        + "  \"challengeTypes\": [\"dns-01\"],\n"
        + "  \"dnsResolvers\": [\"" + dns.address() + "\"],\n"
        + "  \"caProfiles\": [{\"keyTypes\": [\"1.2.840.10045.2.1\"],"
        + " \"ca\": \"" + GatewayTestEnv.CA + "\", \"tlsProfile\": \"" + GatewayTestEnv.PROFILE
        + "\"}]\n"
        + "}\n";
    AcmeConf.Acme acmeConf = AcmeConf.Acme.parse(JsonParser.parseMap(conf, false));
    acmeConf.validate();
    X509CsrVerifier csrVerifier = GatewayUtil.csrVerifier(
        env.ca().securities().securityFactory(), env.popControl());
    return new X509AcmeResponder(env.sdk(),
          csr -> {
            boolean valid = csrVerifier.verify(csr);
            if (writeToDbWhileFinalizing) {
              writeToDb(responder);
            }
            return valid;
          },
          acmeConf, workDir.toString());
  }

  @AfterClass
  public static void shutdown() {
    if (responder != null) {
      responder.close();
    }
    if (acmeDatasource != null) {
      acmeDatasource.close();
    }
    for (DataSourceWrapper ds : extraDatasources) {
      ds.close();
    }
    if (dns != null) {
      dns.close();
    }
    if (env != null) {
      env.close();
    }
  }

  /** The HTTP methods through the servlet ({@code X509AcmeHttpServlet}). */
  @Test
  public void httpMethodsViaServlet() throws Exception {
    X509AcmeHttpServlet servlet = new X509AcmeHttpServlet(false, responder);
    // RFC 8555 7.2: HEAD and GET for newNonce
    ServletResp resp = callServlet(servlet, "HEAD", "/new-nonce");
    Assert.assertEquals(200, resp.status);
    Assert.assertNotNull("Replay-Nonce", resp.headers.get("replay-nonce"));
    Assert.assertEquals(204, callServlet(servlet, "GET", "/new-nonce").status);
    Assert.assertEquals(405, callServlet(servlet, "PUT", "/new-nonce").status);

    Assert.assertEquals(200, callServlet(servlet, "GET", "/directory").status);
    Assert.assertEquals(405, callServlet(servlet, "HEAD", "/directory").status);
    Assert.assertEquals(405, callServlet(servlet, "DELETE", "/directory").status);
    // the other commands only via POST
    Assert.assertEquals(405, callServlet(servlet, "GET", "/new-account").status);
  }

  private static ServletResp callServlet(X509AcmeHttpServlet servlet, String method, String path)
      throws Exception {
    TestHttpRequest req = new TestHttpRequest(method).header("Host", HOST);
    req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, path);
    ServletResp resp = new ServletResp();
    servlet.service(req, resp);
    return resp;
  }

  private static final class ServletResp implements XiHttpResponse {

    private int status = 200;

    private final Map<String, String> headers = new HashMap<>();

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
    }

    @Override
    public void addHeader(String name, String value) {
      headers.put(name.toLowerCase(Locale.ROOT), value);
    }

    @Override
    public void setHeader(String name, String value) {
      headers.put(name.toLowerCase(Locale.ROOT), value);
    }

    @Override
    public void setContentLength(int len) {
    }

    @Override
    public OutputStream getOutputStream() {
      return new ByteArrayOutputStream();
    }

  }

  @Test
  public void directory() throws Exception {
    HttpResponse resp = newClient().get(BASE_URL + "directory");
    Assert.assertEquals(200, resp.statusCode());
    JsonMap dir = json(resp);
    Assert.assertEquals(BASE_URL + "new-nonce", dir.getString("newNonce"));
    Assert.assertEquals(BASE_URL + "new-account", dir.getString("newAccount"));
    Assert.assertEquals(BASE_URL + "new-order", dir.getString("newOrder"));
    Assert.assertEquals(BASE_URL + "revoke-cert", dir.getString("revokeCert"));
  }

  @Test
  public void newNonce() {
    X509AcmeTestClient client = newClient();
    Assert.assertNotEquals(client.newNonce(), client.newNonce());
  }

  @Test
  public void issueAndRevokeCertificate() throws Exception {
    X509AcmeTestClient client = newAccount();
    String domain = "acme-issue.example.org";

    // order and authorization
    HttpResponse resp = newOrder(client, domain);
    Assert.assertEquals(201, resp.statusCode());
    String orderUrl = header(resp, "Location");
    JsonMap order = json(resp);
    Assert.assertEquals("pending", order.getString("status"));
    String finalizeUrl = order.getString("finalize");
    String authzUrl = order.getStringList("authorizations").get(0);

    // dns-01 challenge
    JsonMap challenge = dns01Challenge(client, authzUrl);
    dns.setTxt("_acme-challenge." + domain, client.dns01Value(challenge.getString("token")));
    resp = client.post(challenge.getString("url"), new JsonMap());
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("valid", waitForStatus(client, authzUrl, "valid"));

    // finalize and download the certificate
    resp = client.post(finalizeUrl, new JsonMap().put("csr", b64(csr(domain))));
    Assert.assertEquals(new String(resp.body(), StandardCharsets.UTF_8), 200, resp.statusCode());
    Assert.assertEquals("valid", waitForStatus(client, orderUrl, "valid"));

    String certUrl = json(client.postAsGet(orderUrl)).getString("certificate");
    resp = client.postAsGet(certUrl);
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/pem-certificate-chain", resp.contentType());
    X509Cert cert = X509Util.parseCert(resp.body());
    Assert.assertEquals(caCert.subject(), cert.issuer());
    cert.verify(caCert.publicKey());
    Assert.assertNotNull("certificate in the CA",
        caManager.getCert(GatewayTestEnv.CA, cert.serialNumber()));

    // revoke
    resp = client.post(BASE_URL + "revoke-cert", new JsonMap()
        .put("certificate", b64(cert.getEncoded())).put("reason", 1));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals(CrlReason.KEY_COMPROMISE,
        caManager.getCert(GatewayTestEnv.CA, cert.serialNumber()).revInfo().reason());
  }

  @Test
  public void finalizeBeforeAuthorizationIsRejected() throws Exception {
    X509AcmeTestClient client = newAccount();
    String domain = "acme-notready.example.org";
    JsonMap order = json(newOrder(client, domain));
    HttpResponse resp = client.post(order.getString("finalize"),
        new JsonMap().put("csr", b64(csr(domain))));
    assertProblem(resp, 403, "orderNotReady");
  }

  @Test
  public void reusedNonceIsRejected() throws Exception {
    X509AcmeTestClient client = newClient();
    String nonce = client.newNonce();
    JsonMap payload = newAccountPayload();
    Assert.assertEquals(201,
        client.postWithNonce(BASE_URL + "new-account", payload, nonce).statusCode());
    HttpResponse resp = client.postWithNonce(BASE_URL + "new-account", payload, nonce);
    assertProblem(resp, 400, "badNonce");
    // RFC 8555, Section 6.5: badNonce with a fresh nonce
    Assert.assertNotNull("Replay-Nonce", header(resp, "Replay-Nonce"));
  }

  @Test
  public void wrongUrlInProtectedHeaderIsRejected() throws Exception {
    X509AcmeTestClient client = newAccount();
    // the signed URL does not match the URL of the request
    HttpResponse resp = client.postRawSigned(BASE_URL + "new-order",
        BASE_URL + "revoke-cert", new JsonMap());
    // RFC 8555, Section 6.4: rejected as unauthorized
    assertProblem(resp, 403, "unauthorized");
  }

  @Test
  public void wrongContentTypeIsRejected() throws Exception {
    HttpResponse resp = newClient().postRaw(BASE_URL + "new-account", "application/json",
        "{}".getBytes(StandardCharsets.UTF_8));
    assertProblem(resp, 415, "malformed");
  }

  @Test
  public void contentTypeWithParameterIsAccepted() throws Exception {
    X509AcmeTestClient client = newClient();
    HttpResponse resp = client.postWithContentType(BASE_URL + "new-account",
        "Application/JOSE+JSON; charset=utf-8",
        new JsonMap().put("termsOfServiceAgreed", true));
    Assert.assertEquals(201, resp.statusCode());
  }

  @Test
  public void unknownAccountIsRejected() throws Exception {
    X509AcmeTestClient client = newClient();
    client.setKid(BASE_URL + "acct/AAAAAAAAAAA");
    HttpResponse resp = newOrder(client, "acme-unknown.example.org");
    Assert.assertTrue("status " + resp.statusCode(),
        resp.statusCode() == 400 || resp.statusCode() == 401 || resp.statusCode() == 403);
  }

  @Test
  public void invalidContactIsRejected() throws Exception {
    X509AcmeTestClient client = newClient();
    HttpResponse resp = client.post(BASE_URL + "new-account", new JsonMap()
        .put("termsOfServiceAgreed", true)
        .put("contact", new String[] {"tel:+49123456"}));
    assertProblem(resp, 400, "unsupportedContact");
  }

  /** An account has at most 10 contacts. */
  @Test
  public void tooManyContactsAreRejected() throws Exception {
    for (int num : new int[] {10, 11}) {
      String[] contacts = new String[num];
      for (int i = 0; i < num; i++) {
        contacts[i] = "mailto:admin" + i + "@example.org";
      }
      HttpResponse resp = newClient().post(BASE_URL + "new-account",
          new JsonMap().put("termsOfServiceAgreed", true).put("contact", contacts));
      if (num == 10) {
        Assert.assertEquals(201, resp.statusCode());
      } else {
        assertProblem(resp, 400, "invalidContact");
      }
    }
  }

  /** The number of identifiers of an order is limited. */
  @Test
  public void tooManyIdentifiersAreRejected() throws Exception {
    X509AcmeTestClient client = newAccount();
    for (int num : new int[] {100, 101}) {
      JsonList identifiers = new JsonList();
      for (int i = 0; i < num; i++) {
        identifiers.add(new JsonMap().put("type", "dns").put("value", "n" + i + ".example.org"));
      }
      HttpResponse resp = client.post(BASE_URL + "new-order",
          new JsonMap().put("identifiers", identifiers));
      if (num == 100) {
        Assert.assertEquals(201, resp.statusCode());
      } else {
        assertProblem(resp, 400, "malformed");
      }
    }
  }

  @Test
  public void unsupportedIdentifierTypeIsRejected() throws Exception {
    X509AcmeTestClient client = newAccount();
    JsonList identifiers = new JsonList();
    identifiers.add(new JsonMap().put("type", "email").put("value", "a@example.org"));
    HttpResponse resp = client.post(BASE_URL + "new-order",
        new JsonMap().put("identifiers", identifiers));
    assertProblem(resp, 400, "unsupportedIdentifier");
  }

  @Test
  public void csrWithoutTheIdentifierIsRejected() throws Exception {
    X509AcmeTestClient client = newAccount();
    String domain = "acme-badcsr.example.org";
    HttpResponse resp = newOrder(client, domain);
    String orderUrl = header(resp, "Location");
    JsonMap order = json(resp);

    JsonMap challenge = dns01Challenge(client, order.getStringList("authorizations").get(0));
    dns.setTxt("_acme-challenge." + domain, client.dns01Value(challenge.getString("token")));
    client.post(challenge.getString("url"), new JsonMap());
    waitForStatus(client, order.getStringList("authorizations").get(0), "valid");
    Assert.assertEquals("ready", waitForStatus(client, orderUrl, "ready"));

    resp = client.post(order.getString("finalize"),
        new JsonMap().put("csr", b64(csr("other.example.org"))));
    assertProblem(resp, 400, "badCSR");
  }

  /**
   * The ACME database must have the certificate format of the gateway (DBSCHEMA entry
   * CERTFORMAT).
   */
  @Test
  public void acmeDatabaseWithOtherCertFormatIsRejected() throws Exception {
    Path workDir = Files.createTempDirectory("xipki-acme-format-test");
    Path dbConf = workDir.resolve("acme-db.properties");
    Files.writeString(dbConf, "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:acme_" + UUID.randomUUID().toString().replace("-", "")
        + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n");
    ConfigurableProperties props = new ConfigurableProperties();
    try (InputStream in = Files.newInputStream(dbConf)) {
      props.load(in);
    }
    try (DataSourceWrapper ds = new DataSourceFactory().createDataSource("acme-format", props)) {
      ScriptRunner.runScript(ds, Paths.get(SQL_SCRIPT).toString(),
          workDir.resolve("acme-init.log"), workDir.resolve("acme-init.error.log"));
      try (java.sql.Connection conn = ds.getConnection();
           java.sql.Statement stmt = conn.createStatement()) {
        stmt.executeUpdate("DELETE FROM DBSCHEMA WHERE NAME='CERTFORMAT'");
        stmt.executeUpdate("INSERT INTO DBSCHEMA (NAME, VALUE2) VALUES ('CERTFORMAT', 'C509')");
      }

      String conf = "{\"baseUrl\": \"" + BASE_URL + "\","
          + " \"dbConf\": \"" + dbConf.toAbsolutePath().toString().replace("\\", "/") + "\","
          + " \"caProfiles\": [{\"keyTypes\": [\"1.2.840.10045.2.1\"],"
          + " \"ca\": \"ca1\", \"tlsProfile\": \"tls\"}]}";
      AcmeConf.Acme acmeConf = AcmeConf.Acme.parse(JsonParser.parseMap(conf, false));
      InvalidConfException ex = Assert.assertThrows(InvalidConfException.class,
          () -> new X509AcmeResponder(env.sdk(),
              GatewayUtil.csrVerifier(env.ca().securities().securityFactory(),
                  env.popControl()), acmeConf, workDir.toString()));
      Assert.assertTrue(ex.getMessage(),
          ex.getMessage().contains("has the certificate format 'C509'"));
    }
  }

  /** ACME-4: the order, authorization and challenge of another account are not found. */
  @Test
  public void resourcesOfOtherAccountAreNotFound() throws Exception {
    X509AcmeTestClient owner = newAccount();
    HttpResponse resp = newOrder(owner, "acme-owner.example.org");
    String orderUrl = header(resp, "Location");
    JsonMap order = json(resp);
    String authzUrl = order.getStringList("authorizations").get(0);
    String challUrl = dns01Challenge(owner, authzUrl).getString("url");

    X509AcmeTestClient other = newAccount();
    for (String url : new String[] {orderUrl, authzUrl, challUrl,
        order.getString("finalize")}) {
      resp = other.postAsGet(url);
      // RFC 8555, Sections 6.5 and 6.7: problem document and Replay-Nonce (ACME-9, ACME-10)
      assertProblem(resp, 404, "malformed");
      Assert.assertNotNull("Replay-Nonce", header(resp, "Replay-Nonce"));
    }

    resp = owner.postAsGet(orderUrl);
    Assert.assertEquals(200, resp.statusCode());
  }

  /** The URL of the orders list without the account ID. */
  @Test
  public void ordersWithoutAccountIdIsNotFound() throws Exception {
    X509AcmeTestClient client = newAccount();
    assertProblem(client.postAsGet(BASE_URL + "orders"), 404, "accountDoesNotExist");
    assertProblem(client.postAsGet(BASE_URL + "orders/"), 404, "accountDoesNotExist");
  }

  /** ACME-6: badSignatureAlgorithm lists the supported algorithms. */
  @Test
  public void badSignatureAlgorithmListsAlgorithms() throws Exception {
    X509AcmeTestClient client = newClient();
    client.setAlg("XS256");
    HttpResponse resp = client.post(BASE_URL + "new-account", newAccountPayload());
    assertProblem(resp, 400, "badSignatureAlgorithm");
    List<String> algs = json(resp).getStringList("algorithms");
    Assert.assertNotNull("algorithms", algs);
    Assert.assertTrue(algs.toString(), algs.contains("ES256"));
  }

  /** ACME-7: the authorization of a wildcard name. */
  @Test
  public void wildcardAuthorization() throws Exception {
    X509AcmeTestClient client = newAccount();
    JsonMap order = json(newOrder(client, "*.acme-wild.example.org"));
    JsonMap authz = json(client.postAsGet(order.getStringList("authorizations").get(0)));
    Assert.assertEquals("acme-wild.example.org", authz.getMap("identifier").getString("value"));
    Assert.assertEquals(Boolean.TRUE, authz.getBool("wildcard"));

    order = json(newOrder(client, "acme-nowild.example.org"));
    authz = json(client.postAsGet(order.getStringList("authorizations").get(0)));
    Assert.assertNull("wildcard", authz.getBool("wildcard"));
  }

  /**
   * ACME-8: an account that holds authorizations for all identifiers of the certificate may
   * revoke it, another account may not.
   */
  @Test
  public void revokeByAccountWithAuthorizations() throws Exception {
    String domain = "acme-revoke-authz.example.org";
    X509AcmeTestClient issuer = newAccount();
    X509Cert cert = issueCert(issuer, domain, csr(domain));

    JsonMap revokePayload = new JsonMap().put("certificate", b64(cert.getEncoded()))
        .put("reason", 4);

    X509AcmeTestClient stranger = newAccount();
    assertProblem(stranger.post(BASE_URL + "revoke-cert", revokePayload), 403, "unauthorized");

    X509AcmeTestClient holder = newAccount();
    validateOrder(holder, domain);
    Assert.assertEquals(200, holder.post(BASE_URL + "revoke-cert", revokePayload).statusCode());
    Assert.assertEquals(CrlReason.SUPERSEDED,
        caManager.getCert(GatewayTestEnv.CA, cert.serialNumber()).revInfo().reason());
  }

  /** ACME-9: GET to a resource other than directory and newNonce. */
  @Test
  public void getToOtherResourceIsRejected() throws Exception {
    HttpResponse resp = newClient().get(BASE_URL + "new-account");
    assertProblem(resp, 405, "malformed");
    Assert.assertNotNull("Replay-Nonce", header(resp, "Replay-Nonce"));
  }

  /** ACME-11: POST-as-GET to the directory and newNonce. */
  @Test
  public void postAsGetToDirectoryAndNewNonce() throws Exception {
    X509AcmeTestClient client = newAccount();
    HttpResponse resp = client.postAsGet(BASE_URL + "directory");
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals(BASE_URL + "new-nonce", json(resp).getString("newNonce"));
    Assert.assertNotNull("Replay-Nonce", header(resp, "Replay-Nonce"));

    resp = client.postAsGet(BASE_URL + "new-nonce");
    Assert.assertEquals(204, resp.statusCode());
    Assert.assertNotNull("Replay-Nonce", header(resp, "Replay-Nonce"));
  }

  /**
   * ACME-14 and ACME-12: deactivating an authorization invalidates the order, and finalizing
   * the invalid order fails with orderNotReady.
   */
  @Test
  public void deactivateAuthorization() throws Exception {
    X509AcmeTestClient client = newAccount();
    String domain = "acme-deactivate.example.org";
    HttpResponse resp = newOrder(client, domain);
    String orderUrl = header(resp, "Location");
    JsonMap order = json(resp);
    String authzUrl = order.getStringList("authorizations").get(0);

    assertProblem(client.post(authzUrl, new JsonMap().put("status", "valid")),
        400, "malformed");

    resp = client.post(authzUrl, new JsonMap().put("status", "deactivated"));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("deactivated", json(resp).getString("status"));
    Assert.assertEquals("invalid", json(client.postAsGet(orderUrl)).getString("status"));

    resp = client.post(order.getString("finalize"), new JsonMap().put("csr", b64(csr(domain))));
    assertProblem(resp, 403, "orderNotReady");
  }

  /** ACME-13: the DNS identifier only in the commonName of the CSR. */
  @Test
  public void csrWithIdentifierOnlyInCommonName() throws Exception {
    X509AcmeTestClient client = newAccount();
    String domain = "acme-cnonly.example.org";
    X509Cert cert = issueCert(client, domain, csrWithoutSan(domain));
    GeneralNames san = cert.subjectAltNames();
    Assert.assertNotNull("subjectAltName", san);
    boolean found = false;
    for (GeneralName gn : san) {
      found |= gn.getTagNo() == GeneralName.tag_dNSName && domain.equals(gn.dNSName());
    }
    Assert.assertTrue("dNSName " + domain, found);
  }

  /** ACME-16: without terms of service, termsOfServiceAgreed false is accepted. */
  @Test
  public void termsOfServiceNotAgreedWithoutTermsOfService() throws Exception {
    HttpResponse resp = newClient().post(BASE_URL + "new-account",
        new JsonMap().put("termsOfServiceAgreed", false));
    Assert.assertEquals(201, resp.statusCode());
  }

  /** Terms of service not agreed: 403 userActionRequired (RFC 8555, Section 7.3.3). */
  @Test
  public void termsOfServiceNotAgreed() throws Exception {
    X509AcmeResponder tosResponder = newResponder(
        "  \"termsOfService\": \"https://example.org/tos\",\n");
    try {
      X509AcmeTestClient client = new X509AcmeTestClient(tosResponder, BASE_URL, HOST);
      HttpResponse resp = client.post(BASE_URL + "new-account",
          new JsonMap().put("termsOfServiceAgreed", false));
      assertProblem(resp, 403, "userActionRequired");
      // RFC 8555, Section 7.3.3: Link header field to the terms of service
      Assert.assertTrue(String.valueOf(resp.headers()), resp.headers().get("Link")
          .contains("<https://example.org/tos>;rel=\"terms-of-service\""));
      assertProblem(client.post(BASE_URL + "new-account", new JsonMap()),
          403, "userActionRequired");
      Assert.assertEquals(201, client.post(BASE_URL + "new-account",
          new JsonMap().put("termsOfServiceAgreed", true)).statusCode());
    } finally {
      tosResponder.close();
    }
  }

  /** An account update to the status revoked is forbidden. */
  @Test
  public void accountUpdateToRevokedIsForbidden() throws Exception {
    X509AcmeTestClient client = newAccount();
    assertProblem(client.post(client.kid(), new JsonMap().put("status", "revoked")),
        403, "unauthorized");
  }

  /** Revocation of a certificate not issued through this ACME server (RFC 8555, 7.6). */
  @Test
  public void revokeCertificateNotIssuedHere() throws Exception {
    X509AcmeTestClient client = newAccount();
    assertProblem(client.post(BASE_URL + "revoke-cert",
        new JsonMap().put("certificate", b64(caCert.getEncoded()))), 403, "unauthorized");
  }

  /** ACME-17: POST-as-GET to a challenge does not start the validation. */
  @Test
  public void postAsGetToChallengeDoesNotStartValidation() throws Exception {
    X509AcmeTestClient client = newAccount();
    JsonMap order = json(newOrder(client, "acme-chall-get.example.org"));
    String authzUrl = order.getStringList("authorizations").get(0);
    JsonMap chall = dns01Challenge(client, authzUrl);

    HttpResponse resp = client.postAsGet(chall.getString("url"));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("pending", json(resp).getString("status"));
    // no TXT record: a started validation would fail
    Thread.sleep(2000);
    Assert.assertEquals("pending", json(client.postAsGet(authzUrl)).getString("status"));
  }

  /** The number of challenges of an account which are validated at the same time is limited. */
  @Test
  public void tooManyChallengesAreRejected() throws Exception {
    X509AcmeResponder limited =
        newStoppedResponder("  \"maxProcessingChallengesPerAccount\": 1,\n");
    try {
      String[] challUrls = new String[3];
      X509AcmeTestClient[] clients = new X509AcmeTestClient[2];
      for (int i = 0; i < clients.length; i++) {
        clients[i] = new X509AcmeTestClient(limited, BASE_URL, HOST);
        HttpResponse resp = clients[i].post(BASE_URL + "new-account", newAccountPayload());
        clients[i].setKid(header(resp, "Location"));
      }

      for (int i = 0; i < challUrls.length; i++) {
        // the first two of the same account
        X509AcmeTestClient client = clients[i / 2];
        JsonMap order = json(newOrder(client, "acme-limit" + i + ".example.org"));
        challUrls[i] = dns01Challenge(client, order.getStringList("authorizations").get(0))
            .getString("url");
      }

      Assert.assertEquals("processing",
          json(clients[0].post(challUrls[0], new JsonMap())).getString("status"));
      HttpResponse resp = clients[0].post(challUrls[1], new JsonMap());
      assertProblem(resp, 429, "rateLimited");
      Assert.assertNotNull("Retry-After", header(resp, "Retry-After"));
      Assert.assertEquals("unchanged", "pending",
          json(clients[0].postAsGet(challUrls[1])).getString("status"));

      // the first one again, and the challenge of another account
      Assert.assertEquals(200, clients[0].post(challUrls[0], new JsonMap()).statusCode());
      Assert.assertEquals("processing",
          json(clients[1].post(challUrls[2], new JsonMap())).getString("status"));
    } finally {
      limited.close();
    }
  }

  /** ACME-18: verification of the external account binding. */
  @Test
  public void externalAccountBinding() throws Exception {
    byte[] macKey = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    X509AcmeResponder eabResponder = newResponder("  \"externalAccountRequired\": true,\n"
        + "  \"eabKeys\": [{\"kid\": \"kid-1\", \"key\": \"" + b64(macKey) + "\"}],\n");
    try {
      String url = BASE_URL + "new-account";
      X509AcmeTestClient client = new X509AcmeTestClient(eabResponder, BASE_URL, HOST);
      Assert.assertEquals(Boolean.TRUE, json(client.get(BASE_URL + "directory"))
          .getMap("meta").getBool("externalAccountRequired"));

      // missing
      assertProblem(client.post(url, newAccountPayload()), 403, "externalAccountRequired");

      // unknown kid, wrong MAC key, wrong url
      for (JsonMap eab : new JsonMap[] {
          client.externalAccountBinding("kid-2", macKey, url),
          client.externalAccountBinding("kid-1", new byte[32], url),
          client.externalAccountBinding("kid-1", macKey, BASE_URL + "new-order")}) {
        assertProblem(client.post(url, newAccountPayload().put("externalAccountBinding", eab)),
            403, "unauthorized");
      }

      // the binding of another account key
      X509AcmeTestClient other = new X509AcmeTestClient(eabResponder, BASE_URL, HOST);
      assertProblem(client.post(url, newAccountPayload().put("externalAccountBinding",
          other.externalAccountBinding("kid-1", macKey, url))), 403, "unauthorized");

      // valid
      JsonMap eab = client.externalAccountBinding("kid-1", macKey, url);
      HttpResponse resp = client.post(url, newAccountPayload().put("externalAccountBinding", eab));
      Assert.assertEquals(201, resp.statusCode());
      Assert.assertEquals(eab.getString("signature"),
          json(resp).getMap("externalAccountBinding").getString("signature"));

      // the same account key finds its account
      Assert.assertEquals(200, client.post(url, newAccountPayload()).statusCode());

      // one account per kid: a valid binding of another account key with the same kid
      X509AcmeTestClient second = new X509AcmeTestClient(eabResponder, BASE_URL, HOST);
      assertProblem(second.post(url, newAccountPayload().put("externalAccountBinding",
          second.externalAccountBinding("kid-1", macKey, url))), 403, "unauthorized");
    } finally {
      eabResponder.close();
    }
  }

  /** The CA and the profile are saved also for an order with notBefore or notAfter. */
  @Test
  public void certReqMetaOfOrderWithNotAfterIsSaved() throws Exception {
    Instant notAfter = Instant.now().plus(5, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
    X509AcmeTestClient client = newAccount();
    String domain = "acme-notafter.example.org";
    JsonMap order = validateOrder(client, domain, notAfter);
    String orderUrl = order.getString("url");
    waitForOrderInDb(orderUrl, OrderStatus.ready);

    // The background thread may write the order to the database while it is being finalized:
    // the CA and the profile, which are set afterwards, must be written too.
    writeToDbWhileFinalizing = true;
    try {
      Assert.assertEquals(200, client.post(order.getString("finalize"),
          new JsonMap().put("csr", b64(csr(domain)))).statusCode());
    } finally {
      writeToDbWhileFinalizing = false;
    }
    CertReqMeta meta = waitForOrderInDb(orderUrl, OrderStatus.valid).certReqMeta();
    Assert.assertEquals(notAfter, meta.notAfter());
    Assert.assertEquals(GatewayTestEnv.CA, meta.ca());
    Assert.assertEquals(GatewayTestEnv.PROFILE, meta.certProfile());
  }

  // ----- helpers -----

  /** Writes the changed accounts and orders to the database, as the background thread does. */
  private static void writeToDb(X509AcmeResponder responder) throws Exception {
    Field field = X509AcmeResponder.class.getDeclaredField("repo");
    field.setAccessible(true);
    Method method = AcmeRepo.class.getDeclaredMethod("writeToDb");
    method.setAccessible(true);
    method.invoke(field.get(responder));
  }

  /** Waits until the order in the database has the status, and returns it. */
  private static AcmeOrder waitForOrderInDb(String orderUrl, OrderStatus status)
      throws Exception {
    byte[] id = Base64.getUrlDecoder().decode(orderUrl.substring(orderUrl.lastIndexOf('/') + 1));
    AcmeDataSource db = new AcmeDataSource(acmeDatasource);
    long deadline = System.currentTimeMillis() + WAIT_MS;
    while (System.currentTimeMillis() < deadline) {
      AcmeOrder order = db.getOrder(Pack.littleEndianToLong(id, 0));
      if (order != null && order.status() == status) {
        return order;
      }
      Thread.sleep(100);
    }
    throw new AssertionError("order is not " + status + " in the database");
  }

  /** Creates an order for the domain and answers its dns-01 challenge. */
  private static JsonMap validateOrder(X509AcmeTestClient client, String domain)
      throws Exception {
    return validateOrder(client, domain, null);
  }

  private static JsonMap validateOrder(X509AcmeTestClient client, String domain, Instant notAfter)
      throws Exception {
    HttpResponse resp = newOrder(client, domain, notAfter);
    String orderUrl = header(resp, "Location");
    JsonMap order = json(resp);
    String authzUrl = order.getStringList("authorizations").get(0);
    JsonMap challenge = dns01Challenge(client, authzUrl);
    dns.setTxt("_acme-challenge." + domain, client.dns01Value(challenge.getString("token")));
    Assert.assertEquals(200, client.post(challenge.getString("url"), new JsonMap()).statusCode());
    Assert.assertEquals("valid", waitForStatus(client, authzUrl, "valid"));
    Assert.assertEquals("ready", waitForStatus(client, orderUrl, "ready"));
    return order.put("url", orderUrl);
  }

  /** Validates an order for the domain, finalizes it with the CSR and returns the cert. */
  private static X509Cert issueCert(X509AcmeTestClient client, String domain, byte[] csr)
      throws Exception {
    JsonMap order = validateOrder(client, domain);
    String orderUrl = order.getString("url");
    HttpResponse resp = client.post(order.getString("finalize"),
        new JsonMap().put("csr", b64(csr)));
    Assert.assertEquals(new String(resp.body(), StandardCharsets.UTF_8), 200, resp.statusCode());
    Assert.assertEquals("valid", waitForStatus(client, orderUrl, "valid"));
    String certUrl = json(client.postAsGet(orderUrl)).getString("certificate");
    return X509Util.parseCert(client.postAsGet(certUrl).body());
  }

  /** Returns a DER-encoded CSR with the domain only in the commonName. */
  private static byte[] csrWithoutSan(String domain) throws Exception {
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateX509KeyPair2(KeySpec.P256);
    return new X509CertificationRequest.CsrBuilder(
        new X500Name("CN=" + domain + ",O=myorg,C=DE"), kp.subjectPublicKeyInfo().x509())
        .build(KeyUtil.getSigner(kp.keypair().getPrivate(), kp.keypair().getPublic())
            .contentSigner())
        .getEncoded();
  }

  private static X509AcmeTestClient newClient() {
    try {
      return new X509AcmeTestClient(responder, BASE_URL, HOST);
    } catch (Exception ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static JsonMap newAccountPayload() {
    return new JsonMap().put("termsOfServiceAgreed", true)
        .put("contact", new String[] {"mailto:admin@example.org"});
  }

  /** Returns a client with a new account. */
  private static X509AcmeTestClient newAccount() throws Exception {
    X509AcmeTestClient client = newClient();
    HttpResponse resp = client.post(BASE_URL + "new-account", newAccountPayload());
    Assert.assertEquals("new-account", 201, resp.statusCode());
    Assert.assertEquals("valid", json(resp).getString("status"));
    String kid = header(resp, "Location");
    Assert.assertNotNull("account URL", kid);
    client.setKid(kid);
    return client;
  }

  private static HttpResponse newOrder(X509AcmeTestClient client, String domain) throws Exception {
    return newOrder(client, domain, null);
  }

  private static HttpResponse newOrder(X509AcmeTestClient client, String domain, Instant notAfter)
      throws Exception {
    JsonList identifiers = new JsonList();
    identifiers.add(new JsonMap().put("type", "dns").put("value", domain));
    JsonMap payload = new JsonMap().put("identifiers", identifiers);
    if (notAfter != null) {
      payload.put("notAfter", notAfter.toString());
    }
    return client.post(BASE_URL + "new-order", payload);
  }

  private static JsonMap dns01Challenge(X509AcmeTestClient client, String authzUrl)
      throws Exception {
    HttpResponse resp = client.postAsGet(authzUrl);
    Assert.assertEquals(200, resp.statusCode());
    List<JsonMap> challenges = json(resp).getList("challenges").toMapList();
    for (JsonMap m : challenges) {
      if ("dns-01".equals(m.getString("type"))) {
        return m;
      }
    }
    throw new AssertionError("no dns-01 challenge");
  }

  /** Polls the resource (authorization or order) until it has the status, or the timeout. */
  private static String waitForStatus(X509AcmeTestClient client, String url, String expected)
      throws Exception {
    long deadline = System.currentTimeMillis() + WAIT_MS;
    String status = null;
    while (System.currentTimeMillis() < deadline) {
      status = json(client.postAsGet(url)).getString("status");
      if (expected.equals(status) || "invalid".equals(status)) {
        return status;
      }
      Thread.sleep(200);
    }
    return status;
  }

  /** Returns a DER-encoded CSR whose subjectAltName contains the domain. */
  private static byte[] csr(String domain) throws Exception {
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateX509KeyPair2(KeySpec.P256);
    Extension san = Extension.ofSubjectAlternativeName(false,
        new GeneralNames(GeneralName.ofDnsName(domain)));
    return new X509CertificationRequest.CsrBuilder(
        new X500Name("CN=" + domain + ",O=myorg,C=DE"), kp.subjectPublicKeyInfo().x509())
        .setAttribute(Attribute.ofExtensionRequest(new Extensions(san)))
        .build(KeyUtil.getSigner(kp.keypair().getPrivate(), kp.keypair().getPublic())
            .contentSigner())
        .getEncoded();
  }

  private static void assertProblem(HttpResponse resp, int status, String type)
      throws Exception {
    Assert.assertEquals("HTTP status", status, resp.statusCode());
    Assert.assertEquals(ERR_PREFIX + type, json(resp).getString("type"));
  }

}
