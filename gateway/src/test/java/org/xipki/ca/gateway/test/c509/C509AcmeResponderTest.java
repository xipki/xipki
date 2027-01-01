// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.acme.client.AcmeClientException;
import org.xipki.acme.client.AcmeTransport;
import org.xipki.acme.client.C509AcmeClient;
import org.xipki.acme.client.ChallengeHandler;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.csr.C509CertificationRequestBuilder;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.AcmeDataSource;
import org.xipki.ca.gateway.acme.AcmeOrder;
import org.xipki.ca.gateway.acme.AcmeRepo;
import org.xipki.ca.gateway.acme.c509.C509AcmeCertUtil;
import org.xipki.ca.gateway.acme.c509.C509AcmeResponder;
import org.xipki.ca.gateway.acme.c509.C509CsrVerifier;
import org.xipki.ca.gateway.acme.type.CertReqMeta;
import org.xipki.ca.gateway.test.FakeDnsServer;
import org.xipki.ca.gateway.test.TestHttpRequest;
import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.cbor.CborTaggedObject;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Pack;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.acme.c509.C509AccountResponse;
import org.xipki.pkix.acme.c509.C509Acme;
import org.xipki.pkix.acme.c509.C509AuthzResponse;
import org.xipki.pkix.acme.c509.C509ChallengeResponse;
import org.xipki.pkix.acme.c509.C509Directory;
import org.xipki.pkix.acme.c509.C509EabCwt;
import org.xipki.pkix.acme.c509.C509Identifier;
import org.xipki.pkix.acme.c509.C509NewAccountPayload;
import org.xipki.pkix.acme.c509.C509NewOrderPayload;
import org.xipki.pkix.acme.c509.C509OrderResponse;
import org.xipki.pkix.acme.c509.C509Problem;
import org.xipki.pkix.cose.CoseAlgorithm;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.cose.CoseSign1;
import org.xipki.pkix.cose.CoseUtil;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;

import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Tests of the CBOR ACME responder (draft-liao-acme-c509) against a C509 CA, with the
 * {@link C509AcmeClient} as client.
 *
 * @author Lijun Liao (xipki)
 */
public class C509AcmeResponderTest {

  private static final String HOST = "acme.example.org";

  private static final String BASE_URL = "https://" + HOST + "/cacme/";

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/shared/" +
      "xipki-mgmt-cli/xipki/sql/h2/acme-init.h2.sql";

  private static final long WAIT_MS = 20_000;

  private static GatewayTestEnv env;

  private static FakeDnsServer dns;

  private static DataSourceWrapper acmeDatasource;

  private static C509AcmeResponder responder;

  private static Path workDir;

  private static String keyTypeP256;

  /** Whether the orders are written to the database after the verification of a CSR. */
  private static volatile boolean writeToDbWhileFinalizing;

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv();
    dns = new FakeDnsServer();

    workDir = Files.createTempDirectory("xipki-cacme-test");
    acmeDatasource = newAcmeDatabase(workDir);
    Path dbConf = workDir.resolve("acme-db.properties");

    keyTypeP256 = C509AcmeCertUtil.parseCsr(
        newCsr(KeyUtil.generateC509KeyPair2(KeySpec.P256), "x.example.org")).keyType();

    C509CsrVerifier csrVerifier = GatewayUtil.c509CsrVerifier(
        env.ca().securities().securityFactory(), env.popControl());
    responder = new C509AcmeResponder(env.sdk(),
        csr -> {
          boolean valid = csrVerifier.verify(csr);
          if (writeToDbWhileFinalizing) {
            writeToDb();
          }
          return valid;
        },
        acmeConf(dbConf, "[\"dns-01\"]"), workDir.toString());
    responder.start();
  }

  /** Creates the ACME database with the certificate format C509 and its dbConf in the dir. */
  private static DataSourceWrapper newAcmeDatabase(Path workDir) throws Exception {
    Path dbConf = workDir.resolve("acme-db.properties");
    Files.writeString(dbConf, "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:cacme_" + UUID.randomUUID().toString().replace("-", "")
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
    DataSourceWrapper ds = new DataSourceFactory().createDataSource("cacme-test", props);
    ScriptRunner.runScript(ds, Paths.get(SQL_SCRIPT).toString(),
        workDir.resolve("acme-init.log"), workDir.resolve("acme-init.error.log"));

    // as "sql --cert-format C509" does.
    Connection conn = ds.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(
        "INSERT INTO DBSCHEMA (NAME,VALUE2) VALUES ('CERTFORMAT','C509')")) {
      ps.executeUpdate();
    } finally {
      ds.returnConnection(conn);
    }
    return ds;
  }

  private static AcmeConf.Acme acmeConf(Path dbConf, String challengeTypes) throws Exception {
    return acmeConf(dbConf, challengeTypes, "");
  }

  /** The ACME configuration, extraConf are additional fields, each followed by a comma. */
  private static AcmeConf.Acme acmeConf(Path dbConf, String challengeTypes, String extraConf)
      throws Exception {
    String conf = "{\n"
        + extraConf
        + "  \"baseUrl\": \"" + BASE_URL + "\",\n"
        + "  \"dbConf\": \"" + dbConf.toAbsolutePath().toString().replace("\\", "/") + "\",\n"
        + "  \"syncDbSeconds\": 1,\n"
        + "  \"challengeTypes\": " + challengeTypes + ",\n"
        + "  \"dnsResolvers\": [\"" + dns.address() + "\"],\n"
        + "  \"caProfiles\": [{\"keyTypes\": [\"" + keyTypeP256 + "\"],"
        + " \"ca\": \"" + GatewayTestEnv.CA + "\", \"tlsProfile\": \"" + GatewayTestEnv.PROFILE
        + "\"}]\n"
        + "}\n";
    return AcmeConf.Acme.parse(JsonParser.parseMap(conf, false));
  }

  @AfterClass
  public static void shutdown() {
    if (responder != null) {
      responder.close();
    }
    if (acmeDatasource != null) {
      acmeDatasource.close();
    }
    if (dns != null) {
      dns.close();
    }
    if (env != null) {
      env.close();
    }
  }

  /** Calls the responder directly. */
  private static final class DirectTransport implements AcmeTransport {

    private final C509AcmeResponder target;

    DirectTransport() {
      this(null);
    }

    /** Calls the given responder, or the shared one if {@code null}. */
    DirectTransport(C509AcmeResponder target) {
      this.target = target;
    }

    @Override
    public AcmeTransport.Response send(String method, String url, String contentType,
                                        String accept, byte[] body) {
      TestHttpRequest req = new TestHttpRequest(method).header("Host", HOST);
      if (contentType != null) {
        req.header("Content-Type", contentType);
      }
      req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, "/" + url.substring(BASE_URL.length()));

      HttpResponse resp = (target == null ? responder : target)
          .service(req, body, new AuditEvent("test"));
      Map<String, String> headers = new HashMap<>();
      if (resp.headers() != null) {
        for (Map.Entry<String, List<String>> e : resp.headers().entrySet()) {
          if (e.getValue() != null && !e.getValue().isEmpty()) {
            headers.put(e.getKey(), e.getValue().get(0));
          }
        }
      }
      return new AcmeTransport.Response(resp.statusCode(), resp.contentType(), headers,
          resp.body());
    }

  }

  private static final class DnsHandler implements ChallengeHandler {

    @Override
    public void prepare(String type, String identifier, String token, String keyAuthorization,
                        String dns01Value) {
      Assert.assertEquals("dns-01", type);
      dns.setTxt("_acme-challenge." + identifier, dns01Value);
    }

    @Override
    public void cleanup(String type, String identifier, String token) {
    }

  }

  private static C509AcmeClient newClient() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    return newClient(kpGen.generateKeyPair());
  }

  private static C509AcmeClient newClient(KeyPair keyPair) throws Exception {
    return newClient(keyPair, null);
  }

  private static C509AcmeClient newClient(KeyPair keyPair, C509AcmeResponder target)
      throws Exception {
    C509AcmeClient client = new C509AcmeClient(BASE_URL + "directory",
        new DirectTransport(target),
        keyPair.getPrivate(), CoseKey.ofPublicKey(keyPair.getPublic()), null);
    client.setPollIntervalMs(100);
    return client;
  }

  private static C509AcmeClient newAccountClient() throws Exception {
    C509AcmeClient client = newClient();
    client.newAccount(List.of("mailto:admin@example.org"), true, null, false);
    return client;
  }

  private static byte[] newCsr(KeyPairWithSubjectPublicKeyInfo kp, String... dnsNames)
      throws Exception {
    C509GeneralName[] names = new C509GeneralName[dnsNames.length];
    for (int i = 0; i < dnsNames.length; i++) {
      names[i] = C509GeneralName.dns(dnsNames[i]);
    }

    return C509CertificationRequestBuilder.of(new C509Name("CN=" + dnsNames[0]),
            kp.subjectPublicKeyInfo().c509())
        .extension(C509Extension.nonCritical(ConstExtensionId.subjectAltName,
            C509AltName.of(names)))
        .build(KeyUtil.getSigner(kp.keypair().getPrivate(), kp.keypair().getPublic())
            .contentSigner())
        .getEncoded();
  }

  private static String domain(String label) {
    return label + "-" + UUID.randomUUID().toString().substring(0, 8) + ".example.org";
  }

  private static void assertError(String expectedType, AcmeClientException ex) {
    Assert.assertEquals(ex.getMessage(), expectedType, ex.errorType());
  }

  /** Creates an order and answers its dns-01 challenges; returns the ready order. */
  private static C509AcmeClient.OrderAndUrl readyOrder(C509AcmeClient client, String... domains)
      throws Exception {
    return readyOrder(client, (Instant) null, domains);
  }

  private static C509AcmeClient.OrderAndUrl readyOrder(
      C509AcmeClient client, Instant notAfter, String... domains) throws Exception {
    List<C509Identifier> ids = new java.util.ArrayList<>();
    for (String d : domains) {
      ids.add(new C509Identifier("dns", d));
    }
    C509AcmeClient.OrderAndUrl orderAndUrl = client.newOrder(ids, null,
        notAfter == null ? null : notAfter.getEpochSecond());
    Assert.assertEquals(C509Acme.STATUS_PENDING, (int) orderAndUrl.order().status());

    for (String authzUrl : orderAndUrl.order().authorizations()) {
      C509AuthzResponse authz = client.getAuthorization(authzUrl);
      C509ChallengeResponse chall = authz.challenges().get(0);
      Assert.assertEquals("dns-01", chall.type());
      dns.setTxt("_acme-challenge." + authz.identifier().value(), client.dns01Value(chall.token()));
      client.respondChallenge(chall.url());
      Assert.assertEquals(C509Acme.STATUS_VALID,
          (int) client.pollAuthorization(authzUrl, WAIT_MS).status());
    }

    C509OrderResponse order = client.pollOrder(orderAndUrl.url(), WAIT_MS);
    Assert.assertEquals(C509Acme.STATUS_READY, (int) order.status());
    return new C509AcmeClient.OrderAndUrl(orderAndUrl.url(), order);
  }

  @Test
  public void directory() throws Exception {
    C509Directory dir = newClient().directory();
    Assert.assertEquals(BASE_URL + "new-nonce", dir.newNonce());
    Assert.assertEquals(BASE_URL + "new-account", dir.newAccount());
    Assert.assertEquals(BASE_URL + "new-order", dir.newOrder());
    Assert.assertEquals(BASE_URL + "revoke-cert", dir.revokeCert());
    Assert.assertEquals(BASE_URL + "key-change", dir.keyChange());
    Assert.assertNull(dir.newAuthz());
  }

  @Test
  public void newNonce() throws Exception {
    DirectTransport transport = new DirectTransport();
    AcmeTransport.Response head = transport.send("HEAD", BASE_URL + "new-nonce", null, null, null);
    Assert.assertEquals(200, head.status());
    Assert.assertNotNull(head.header("Replay-Nonce"));
    Assert.assertEquals(204,
        transport.send("GET", BASE_URL + "new-nonce", null, null, null).status());
    // POST-as-GET is allowed (RFC 8555, Section 6.3), but not without a CWT
    assertProblem(transport.send("POST", BASE_URL + "new-nonce", null, null, null),
        415, "malformed");

    C509AcmeClient client = newClient();
    Assert.assertNotEquals(client.newNonce(), client.newNonce());
  }

  @Test
  public void newAccountAndExisting() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = kpGen.generateKeyPair();

    C509AcmeClient client = newClient(kp);
    // no account yet
    try {
      client.newAccount(null, null, null, true);
      Assert.fail("onlyReturnExisting for an unknown key must fail");
    } catch (AcmeClientException ex) {
      assertError("accountDoesNotExist", ex);
    }

    C509AccountResponse account =
        client.newAccount(List.of("mailto:admin@example.org"), true, null, false);
    Assert.assertEquals(C509Acme.STATUS_VALID, (int) account.status());
    Assert.assertEquals(List.of("mailto:admin@example.org"), account.contact());
    String accountUrl = client.accountUrl();
    Assert.assertTrue(accountUrl, accountUrl.startsWith(BASE_URL + "acct/"));

    // same key: the existing account
    C509AcmeClient client2 = newClient(kp);
    client2.newAccount(null, null, null, true);
    Assert.assertEquals(accountUrl, client2.accountUrl());

    C509AccountResponse updated = client2.updateAccount(List.of("mailto:other@example.org"));
    Assert.assertEquals(List.of("mailto:other@example.org"), updated.contact());
    Assert.assertEquals(List.of("mailto:other@example.org"), client.getAccount().contact());
  }

  @Test
  public void newAccountEd25519() throws Exception {
    KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    C509AcmeClient client = newClient(kp);
    client.newAccount(null, true, null, false);
    Assert.assertEquals(C509Acme.STATUS_VALID, (int) client.getAccount().status());
  }

  @Test
  public void invalidContact() throws Exception {
    try {
      newClient().newAccount(List.of("tel:+491234"), true, null, false);
      Assert.fail("unsupported contact must be rejected");
    } catch (AcmeClientException ex) {
      assertError("unsupportedContact", ex);
    }
  }

  @Test
  public void badNonce() throws Exception {
    C509AcmeClient client = newAccountClient();
    String url = client.accountUrl();
    byte[] body = client.signRequest(url, new byte[16], null, true);
    AcmeTransport.Response resp = client.postRaw(url, body);
    Assert.assertEquals(400, resp.status());
    Assert.assertEquals(C509Acme.CT_PROBLEM, resp.contentType());
    C509Problem problem = C509Problem.parse(CoseUtil.decodeMap(resp.body()));
    Assert.assertEquals(C509Acme.ERROR_PREFIX + "badNonce", problem.type());
    Assert.assertNotNull(resp.header("Replay-Nonce"));
  }

  @Test
  public void wrongAud() throws Exception {
    C509AcmeClient client = newAccountClient();
    byte[] body = client.signRequest(BASE_URL + "new-order", null, null, true);
    // RFC 8555, Section 6.4: rejected as unauthorized
    assertProblem(client.postRaw(client.accountUrl(), body), 403, "unauthorized");
  }

  @Test
  public void compressedAccountKeyIsRejected() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = kpGen.generateKeyPair();
    C509AcmeClient client = newClient(kp);
    CoseKey key = client.publicKey();

    // the account key in kccs with a compressed point (y is a boolean)
    Map<Object, Object> compressedKey = new LinkedHashMap<>(key.toCbor());
    compressedKey.put(-3L, Boolean.TRUE);
    Map<Long, Object> header = new LinkedHashMap<>();
    header.put(C509Acme.HDR_KCCS,
        Map.of(C509Acme.CLAIM_CNF, Map.of(C509Acme.CNF_COSE_KEY, compressedKey)));

    String url = client.directory().newAccount();
    Map<Long, Object> claims = new LinkedHashMap<>();
    claims.put(C509Acme.CLAIM_AUD, url);
    claims.put(C509Acme.CLAIM_ACME_NONCE, Base64.getUrlDecoder().decode(client.newNonce()));
    claims.put(C509Acme.CLAIM_ACME_PAYLOAD,
        new C509NewAccountPayload().setTermsOfServiceAgreed(true).toMap());

    byte[] body = CoseSign1.sign(header, CoseUtil.encode(claims), CoseAlgorithm.ES256, key,
        kp.getPrivate()).getEncoded();
    assertProblem(client.postRaw(url, body), 400, "badPublicKey");
  }

  @Test
  public void tamperedSignature() throws Exception {
    C509AcmeClient client = newAccountClient();
    byte[] body = client.signRequest(client.accountUrl(), null, null, true);
    body[body.length - 1] ^= 0x01;
    assertProblem(client.postRaw(client.accountUrl(), body), 400, "malformed");
  }

  @Test
  public void jsonAcmeAccountUrlIsUnknown() throws Exception {
    // draft-liao-acme-c509, Coexistence: an account URL of JSON ACME is not a CBOR ACME account,
    // even with the same id and the same key.
    C509AcmeClient client = newAccountClient();
    String cborAccountUrl = client.accountUrl();
    String id = cborAccountUrl.substring(cborAccountUrl.lastIndexOf('/') + 1);
    // POST-as-GET to the CBOR ACME account URL, with the JSON ACME account URL as kid
    client.setAccountUrl("https://" + HOST + "/acme/acct/" + id);
    byte[] body = client.signRequest(cborAccountUrl, null, null, true);
    assertProblem(client.postRaw(cborAccountUrl, body), 400, "accountDoesNotExist");
  }

  @Test
  public void unknownKid() throws Exception {
    C509AcmeClient client = newAccountClient();
    C509AcmeClient other = newClient();
    other.setAccountUrl(BASE_URL + "acct/AAAAAAAAAAA");
    try {
      other.getAccount();
      Assert.fail("unknown account must be rejected");
    } catch (AcmeClientException ex) {
      assertError("accountDoesNotExist", ex);
    }

    // kid of another account, signed by a wrong key
    other.setAccountUrl(client.accountUrl());
    try {
      other.getAccount();
      Assert.fail("wrong key must be rejected");
    } catch (AcmeClientException ex) {
      assertError("malformed", ex);
    }
  }

  @Test
  public void kccsNotAllowedForNewOrder() throws Exception {
    C509AcmeClient client = newAccountClient();
    String url = client.directory().newOrder();
    byte[] body = client.signRequest(url, null,
        new C509NewOrderPayload().setIdentifiers(
            List.of(new C509Identifier("dns", domain("kccs")))), false);
    assertProblem(client.postRaw(url, body), 400, "malformed");
  }

  @Test
  public void wrongContentType() throws Exception {
    C509AcmeClient client = newAccountClient();
    byte[] body = client.signRequest(client.accountUrl(), null, null, true);
    AcmeTransport.Response resp = new DirectTransport().send("POST", client.accountUrl(),
        "application/jose+json", null, body);
    assertProblem(resp, 415, "malformed");
  }

  @Test
  public void contentTypeWithParameter() throws Exception {
    C509AcmeClient client = newAccountClient();
    byte[] body = client.signRequest(client.accountUrl(), null, null, true);
    AcmeTransport.Response resp = new DirectTransport().send("POST", client.accountUrl(),
        "Application/CWT; foo=bar", null, body);
    Assert.assertEquals(200, resp.status());
  }

  @Test
  public void unsupportedIdentifier() throws Exception {
    C509AcmeClient client = newAccountClient();
    try {
      client.newOrder(List.of(new C509Identifier("ip", "10.0.0.1")), null, null);
      Assert.fail("ip identifiers are not supported");
    } catch (AcmeClientException ex) {
      assertError("unsupportedIdentifier", ex);
    }
  }

  /** Writes the changed accounts and orders to the database, as the background thread does. */
  private static void writeToDb() throws Exception {
    Field field = C509AcmeResponder.class.getDeclaredField("repo");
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

  /** The CA and the profile are saved also for an order with notBefore or notAfter. */
  @Test
  public void certReqMetaOfOrderWithNotAfterIsSaved() throws Exception {
    Instant notAfter = Instant.now().plus(5, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
    C509AcmeClient client = newAccountClient();
    String domain = domain("notafter");
    C509AcmeClient.OrderAndUrl order = readyOrder(client, notAfter, domain);
    waitForOrderInDb(order.url(), OrderStatus.ready);

    // The background thread may write the order to the database while it is being finalized:
    // the CA and the profile, which are set afterwards, must be written too.
    writeToDbWhileFinalizing = true;
    try {
      client.finalizeOrder(order.order().finalizeUrl(),
          newCsr(KeyUtil.generateC509KeyPair2(KeySpec.P256), domain));
    } finally {
      writeToDbWhileFinalizing = false;
    }
    CertReqMeta meta = waitForOrderInDb(order.url(), OrderStatus.valid).certReqMeta();
    Assert.assertEquals(notAfter, meta.notAfter());
    Assert.assertEquals(GatewayTestEnv.CA, meta.ca());
    Assert.assertEquals(GatewayTestEnv.PROFILE, meta.certProfile());
  }

  @Test
  public void enrollAndRevokeWithAccountKey() throws Exception {
    C509AcmeClient client = newAccountClient();
    String domain = domain("enroll");
    String domain2 = domain("enroll2");
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);

    byte[] chainBytes = client.enroll(List.of(domain, domain2), newCsr(kp, domain, domain2),
        "dns-01", new DnsHandler(), WAIT_MS);
    CoseC509 chain = CoseC509.parse(chainBytes);
    Assert.assertEquals(2, chain.size());
    C509Certificate cert = chain.first();
    Assert.assertArrayEquals(env.ca().c509CaCert().getEncoded(),
        chain.getAtIndex(1).getEncoded());
    Assert.assertArrayEquals(cert.issuer().getEncoded(),
        chain.getAtIndex(1).subject().getEncoded());

    byte[] certBytes = cert.getEncoded();
    client.revoke(certBytes, 1);
    try {
      client.revoke(certBytes, 1);
      Assert.fail("second revocation must fail");
    } catch (AcmeClientException ex) {
      assertError("alreadyRevoked", ex);
    }
  }

  @Test
  public void revokeWithCertKey() throws Exception {
    C509AcmeClient client = newAccountClient();
    String domain = domain("certkey");
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    byte[] certBytes = CoseC509.parse(client.enroll(List.of(domain), newCsr(kp, domain),
        "dns-01", new DnsHandler(), WAIT_MS)).first().getEncoded();

    // another account must not revoke it
    C509AcmeClient other = newAccountClient();
    try {
      other.revoke(certBytes, null);
      Assert.fail("other account must not revoke the certificate");
    } catch (AcmeClientException ex) {
      assertError("unauthorized", ex);
    }

    // signed with a key that is not the one of the certificate
    KeyPair wrongKp = KeyUtil.generateC509KeyPair2(KeySpec.P256).keypair();
    try {
      other.revokeWithCertKey(certBytes, null, wrongKp.getPrivate(),
          CoseKey.ofPublicKey(wrongKp.getPublic()));
      Assert.fail("wrong certificate key must be rejected");
    } catch (AcmeClientException ex) {
      Assert.assertEquals(403, ex.httpStatus());
      assertError("unauthorized", ex);
    }

    // a certificate not issued through this ACME server
    try {
      other.revoke(env.ca().c509CaCert().getEncoded(), null);
      Assert.fail("certificate not issued here must be rejected");
    } catch (AcmeClientException ex) {
      Assert.assertEquals(403, ex.httpStatus());
      assertError("unauthorized", ex);
    }

    KeyPair certKp = kp.keypair();
    other.revokeWithCertKey(certBytes, 4, certKp.getPrivate(),
        CoseKey.ofPublicKey(certKp.getPublic()));
  }

  @Test
  public void badRevocationReason() throws Exception {
    C509AcmeClient client = newAccountClient();
    String domain = domain("reason");
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    byte[] certBytes = CoseC509.parse(client.enroll(List.of(domain), newCsr(kp, domain),
        "dns-01", new DnsHandler(), WAIT_MS)).first().getEncoded();
    try {
      // removeFromCRL is not permitted for clients
      client.revoke(certBytes, 8);
      Assert.fail("reason removeFromCRL must be rejected");
    } catch (AcmeClientException ex) {
      assertError("badRevocationReason", ex);
    }
  }

  @Test
  public void finalizeWithBadCsr() throws Exception {
    C509AcmeClient client = newAccountClient();
    String domain = domain("badcsr");
    C509AcmeClient.OrderAndUrl order = readyOrder(client, domain);
    String finalizeUrl = order.order().finalizeUrl();

    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    // SAN with a name not in the order
    expectBadCsr(client, finalizeUrl, newCsr(kp, domain, domain("other")));
    // CN not in the order
    expectBadCsr(client, finalizeUrl, newCsr(kp, domain("cn")));
    // not a CSR at all
    expectBadCsr(client, finalizeUrl, new byte[]{1, 2, 3});
    // unsupported key type (Ed25519 is not in caProfiles.keyTypes)
    expectBadCsr(client, finalizeUrl,
        newCsr(KeyUtil.generateC509KeyPair2(KeySpec.ED25519), domain));

    // the order is still ready
    Assert.assertEquals(C509Acme.STATUS_READY, (int) client.getOrder(order.url()).status());

    // a valid CSR
    C509OrderResponse finalized = client.finalizeOrder(finalizeUrl, newCsr(kp, domain));
    Assert.assertEquals(C509Acme.STATUS_PROCESSING, (int) finalized.status());
    C509OrderResponse valid = client.pollOrder(order.url(), WAIT_MS);
    Assert.assertEquals(C509Acme.STATUS_VALID, (int) valid.status());
    Assert.assertNotNull(valid.certificate());

    // finalize again
    try {
      client.finalizeOrder(finalizeUrl, newCsr(kp, domain));
      Assert.fail("finalize of a valid order must fail");
    } catch (AcmeClientException ex) {
      assertError("orderNotReady", ex);
    }

    // the order is not visible to other accounts
    try {
      newAccountClient().getOrder(order.url());
      Assert.fail("order of another account must not be visible");
    } catch (AcmeClientException ex) {
      Assert.assertEquals(404, ex.httpStatus());
    }
  }

  private static void expectBadCsr(C509AcmeClient client, String finalizeUrl, byte[] csr) {
    try {
      client.finalizeOrder(finalizeUrl, csr);
      Assert.fail("invalid CSR must be rejected");
    } catch (AcmeClientException ex) {
      assertError("badCSR", ex);
    }
  }

  @Test
  public void finalizeNotReady() throws Exception {
    C509AcmeClient client = newAccountClient();
    String domain = domain("notready");
    C509AcmeClient.OrderAndUrl order =
        client.newOrder(List.of(new C509Identifier("dns", domain)), null, null);
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    try {
      client.finalizeOrder(order.order().finalizeUrl(), newCsr(kp, domain));
      Assert.fail("finalize of a pending order must fail");
    } catch (AcmeClientException ex) {
      assertError("orderNotReady", ex);
    }
  }

  @Test
  public void ordersList() throws Exception {
    C509AcmeClient client = newAccountClient();
    C509AcmeClient.OrderAndUrl order =
        client.newOrder(List.of(new C509Identifier("dns", domain("list"))), null, null);
    String ordersUrl = client.getAccount().orders();
    AcmeTransport.Response resp = client.post(ordersUrl, null, true);
    Assert.assertEquals(200, resp.status());
    Assert.assertEquals(List.of(order.url()),
        org.xipki.pkix.acme.c509.C509OrdersResponse.parse(
            CoseUtil.decodeMap(resp.body())).orders());
  }

  @Test
  public void keyChange() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair oldKp = kpGen.generateKeyPair();
    KeyPair newKp = kpGen.generateKeyPair();

    C509AcmeClient client = newClient(oldKp);
    client.newAccount(null, true, null, false);
    String accountUrl = client.accountUrl();

    // the new key is used by another account
    C509AcmeClient usedKeyClient = newAccountClient();
    try {
      usedKeyClient.changeKey(oldKp.getPrivate(), CoseKey.ofPublicKey(oldKp.getPublic()), null);
      Assert.fail("key of another account must be rejected");
    } catch (AcmeClientException ex) {
      Assert.assertEquals(409, ex.httpStatus());
    }

    client.changeKey(newKp.getPrivate(), CoseKey.ofPublicKey(newKp.getPublic()), null);
    Assert.assertEquals(C509Acme.STATUS_VALID, (int) client.getAccount().status());

    // the new key finds the account
    C509AcmeClient newKeyClient = newClient(newKp);
    newKeyClient.newAccount(null, null, null, true);
    Assert.assertEquals(accountUrl, newKeyClient.accountUrl());

    // the old key does not
    try {
      newClient(oldKp).newAccount(null, null, null, true);
      Assert.fail("old key must not find the account");
    } catch (AcmeClientException ex) {
      assertError("accountDoesNotExist", ex);
    }
  }

  @Test
  public void deactivateAccount() throws Exception {
    C509AcmeClient client = newAccountClient();
    C509AccountResponse account = client.deactivateAccount();
    Assert.assertEquals(C509Acme.STATUS_DEACTIVATED, (int) account.status());
    try {
      client.getAccount();
      Assert.fail("deactivated account must be rejected");
    } catch (AcmeClientException ex) {
      assertError("unauthorized", ex);
    }
  }

  @Test
  public void tlsAlpnIsRejected() throws Exception {
    Path dbConf = workDir.resolve("acme-db.properties");
    try {
      new C509AcmeResponder(env.sdk(),
          GatewayUtil.c509CsrVerifier(env.ca().securities().securityFactory(), env.popControl()),
          acmeConf(dbConf, "[\"dns-01\", \"tls-alpn-01\"]"), workDir.toString());
      Assert.fail("tls-alpn-01 must be rejected");
    } catch (InvalidConfException ex) {
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("tls-alpn-01"));
    }
  }

  /** An order has at most 100 identifiers, and an account at most 10 contacts. */
  @Test
  public void tooManyIdentifiersAndContactsAreRejected() throws Exception {
    C509AcmeClient client = newAccountClient();
    List<C509Identifier> identifiers = new ArrayList<>();
    for (int i = 0; i < 100; i++) {
      identifiers.add(new C509Identifier("dns", "n" + i + ".example.org"));
    }
    Assert.assertEquals(100,
        client.newOrder(identifiers, null, null).order().authorizations().size());

    identifiers.add(new C509Identifier("dns", "n100.example.org"));
    try {
      client.newOrder(identifiers, null, null);
      Assert.fail("too many identifiers must be rejected");
    } catch (AcmeClientException ex) {
      assertError("malformed", ex);
    }

    List<String> contacts = new ArrayList<>();
    for (int i = 0; i < 11; i++) {
      contacts.add("mailto:admin" + i + "@example.org");
    }
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    try {
      newClient(kpGen.generateKeyPair(), responder).newAccount(contacts, true, null, false);
      Assert.fail("too many contacts must be rejected");
    } catch (AcmeClientException ex) {
      assertError("invalidContact", ex);
    }
  }

  /** The number of challenges of an account which are validated at the same time is limited. */
  @Test
  public void tooManyChallengesAreRejected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-cacme-limit-test");
    DataSourceWrapper db = newAcmeDatabase(dir);
    // not started: the challenges are not validated
    C509AcmeResponder limited = new C509AcmeResponder(env.sdk(),
        GatewayUtil.c509CsrVerifier(env.ca().securities().securityFactory(), env.popControl()),
        acmeConf(dir.resolve("acme-db.properties"), "[\"dns-01\"]",
            "  \"maxProcessingChallengesPerAccount\": 1,\n"), dir.toString());
    try {
      KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
      kpGen.initialize(new ECGenParameterSpec("secp256r1"));
      C509AcmeClient client = newClient(kpGen.generateKeyPair(), limited);
      client.newAccount(null, true, null, false);

      String[] challUrls = new String[2];
      for (int i = 0; i < challUrls.length; i++) {
        String authzUrl = client.newOrder(
            List.of(new C509Identifier("dns", domain("limit"))), null, null)
            .order().authorizations().get(0);
        challUrls[i] = client.getAuthorization(authzUrl).challenges().get(0).url();
      }

      client.respondChallenge(challUrls[0]);
      AcmeTransport.Response resp = client.post(challUrls[1], Map.of(), true);
      assertProblem(resp, 429, "rateLimited");
      Assert.assertNotNull("Retry-After", resp.header("Retry-After"));
    } finally {
      limited.close();
      db.close();
    }
  }

  /** ACME-4: the authorization and challenge of another account are not found. */
  @Test
  public void resourcesOfOtherAccountAreNotFound() throws Exception {
    C509AcmeClient owner = newAccountClient();
    C509AcmeClient.OrderAndUrl order =
        owner.newOrder(List.of(new C509Identifier("dns", domain("owner"))), null, null);
    String authzUrl = order.order().authorizations().get(0);
    String challUrl = owner.getAuthorization(authzUrl).challenges().get(0).url();

    C509AcmeClient other = newAccountClient();
    for (String url : new String[] {order.url(), authzUrl, challUrl,
        order.order().finalizeUrl()}) {
      AcmeTransport.Response resp = other.post(url, null, true);
      // RFC 8555, Sections 6.5 and 6.7: problem document and Replay-Nonce (ACME-9, ACME-10)
      assertProblem(resp, 404, "malformed");
      Assert.assertNotNull("Replay-Nonce", resp.header("Replay-Nonce"));
    }
  }

  /** ACME-6: badSignatureAlgorithm lists the supported algorithms. */
  @Test
  public void badSignatureAlgorithmListsAlgorithms() throws Exception {
    C509AcmeClient client = newAccountClient();
    // the COSE algorithm -65535 is not supported
    Map<Long, Object> header = new LinkedHashMap<>();
    header.put(C509Acme.HDR_ALG, -65535L);
    header.put(C509Acme.HDR_KID, client.accountUrl().getBytes(StandardCharsets.UTF_8));
    Map<Long, Object> claims = new LinkedHashMap<>();
    claims.put(C509Acme.CLAIM_AUD, client.accountUrl());
    claims.put(C509Acme.CLAIM_ACME_NONCE, Base64.getUrlDecoder().decode(client.newNonce()));
    byte[] body = CoseUtil.encode(new CborTaggedObject(CoseSign1.TAG, List.of(
        CoseUtil.encode(header), CborMap.EMPTY, CoseUtil.encode(claims), new byte[64])));
    AcmeTransport.Response resp = client.postRaw(client.accountUrl(), body);
    assertProblem(resp, 400, "badSignatureAlgorithm");
    List<Integer> algs = C509Problem.parse(CoseUtil.decodeMap(resp.body())).algorithms();
    Assert.assertNotNull("algorithms", algs);
    Assert.assertTrue(algs.toString(), algs.contains(CoseAlgorithm.ES256.id()));
  }

  /** ACME-7: the authorization of a wildcard name. */
  @Test
  public void wildcardAuthorization() throws Exception {
    C509AcmeClient client = newAccountClient();
    String base = domain("wild");
    C509AcmeClient.OrderAndUrl order =
        client.newOrder(List.of(new C509Identifier("dns", "*." + base)), null, null);
    C509AuthzResponse authz = client.getAuthorization(order.order().authorizations().get(0));
    Assert.assertEquals(base, authz.identifier().value());
    Assert.assertEquals(Boolean.TRUE, authz.wildcard());

    order = client.newOrder(List.of(new C509Identifier("dns", domain("nowild"))), null, null);
    authz = client.getAuthorization(order.order().authorizations().get(0));
    Assert.assertNull("wildcard", authz.wildcard());
  }

  /**
   * ACME-8: an account that holds authorizations for all identifiers of the certificate may
   * revoke it, another account may not.
   */
  @Test
  public void revokeByAccountWithAuthorizations() throws Exception {
    String domain = domain("revoke-authz");
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    byte[] certBytes = CoseC509.parse(newAccountClient().enroll(List.of(domain),
        newCsr(kp, domain), "dns-01", new DnsHandler(), WAIT_MS)).first().getEncoded();

    try {
      newAccountClient().revoke(certBytes, 4);
      Assert.fail("account without authorizations must not revoke");
    } catch (AcmeClientException ex) {
      Assert.assertEquals(403, ex.httpStatus());
      assertError("unauthorized", ex);
    }

    C509AcmeClient holder = newAccountClient();
    readyOrder(holder, domain);
    holder.revoke(certBytes, 4);
  }

  /** ACME-9: GET to a resource other than directory and newNonce. */
  @Test
  public void getToOtherResourceIsRejected() throws Exception {
    AcmeTransport.Response resp =
        new DirectTransport().send("GET", BASE_URL + "new-account", null, null, null);
    assertProblem(resp, 405, "malformed");
    Assert.assertNotNull("Replay-Nonce", resp.header("Replay-Nonce"));
  }

  /** ACME-11: POST-as-GET to the directory and newNonce. */
  @Test
  public void postAsGetToDirectoryAndNewNonce() throws Exception {
    C509AcmeClient client = newAccountClient();
    AcmeTransport.Response resp = client.post(BASE_URL + "directory", null, true);
    Assert.assertEquals(200, resp.status());
    Assert.assertEquals(BASE_URL + "new-nonce",
        C509Directory.parse(CoseUtil.decodeMap(resp.body())).newNonce());
    Assert.assertNotNull("Replay-Nonce", resp.header("Replay-Nonce"));

    resp = client.post(BASE_URL + "new-nonce", null, true);
    Assert.assertEquals(204, resp.status());
    Assert.assertNotNull("Replay-Nonce", resp.header("Replay-Nonce"));
  }

  /**
   * ACME-14 and ACME-12: deactivating an authorization invalidates the order, and finalizing
   * the invalid order fails with orderNotReady.
   */
  @Test
  public void deactivateAuthorization() throws Exception {
    C509AcmeClient client = newAccountClient();
    String domain = domain("deactivate");
    C509AcmeClient.OrderAndUrl order =
        client.newOrder(List.of(new C509Identifier("dns", domain)), null, null);
    String authzUrl = order.order().authorizations().get(0);

    assertProblem(client.post(authzUrl, Map.of(1L, (long) C509Acme.STATUS_VALID), true),
        400, "malformed");

    AcmeTransport.Response resp =
        client.post(authzUrl, Map.of(1L, (long) C509Acme.STATUS_DEACTIVATED), true);
    Assert.assertEquals(200, resp.status());
    Assert.assertEquals(C509Acme.STATUS_DEACTIVATED,
        (int) C509AuthzResponse.parse(CoseUtil.decodeMap(resp.body())).status());
    Assert.assertEquals(C509Acme.STATUS_INVALID, (int) client.getOrder(order.url()).status());

    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    try {
      client.finalizeOrder(order.order().finalizeUrl(), newCsr(kp, domain));
      Assert.fail("finalize of an invalid order must fail");
    } catch (AcmeClientException ex) {
      Assert.assertEquals(403, ex.httpStatus());
      assertError("orderNotReady", ex);
    }
  }

  /** ACME-13: the DNS identifier only in the common name of the CSR. */
  @Test
  public void csrWithIdentifierOnlyInCommonName() throws Exception {
    C509AcmeClient client = newAccountClient();
    String domain = domain("cnonly");
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    byte[] csr = C509CertificationRequestBuilder.of(new C509Name("CN=" + domain),
            kp.subjectPublicKeyInfo().c509())
        .build(KeyUtil.getSigner(kp.keypair().getPrivate(), kp.keypair().getPublic())
            .contentSigner())
        .getEncoded();
    C509Certificate cert = CoseC509.parse(client.enroll(List.of(domain), csr, "dns-01",
        new DnsHandler(), WAIT_MS)).first();
    C509AltName san = cert.extensions().subjectAltName();
    Assert.assertNotNull("subjectAltName", san);
    Assert.assertEquals(domain, san.names().getAt(0).text());
  }

  /** ACME-16: without terms of service, termsOfServiceAgreed false is accepted. */
  @Test
  public void termsOfServiceNotAgreedWithoutTermsOfService() throws Exception {
    C509AccountResponse account = newClient().newAccount(null, Boolean.FALSE, null, false);
    Assert.assertEquals(C509Acme.STATUS_VALID, (int) account.status());
  }

  /** Terms of service not agreed: 403 userActionRequired (RFC 8555, Section 7.3.3). */
  @Test
  public void termsOfServiceNotAgreed() throws Exception {
    Path tosDir = Files.createTempDirectory("xipki-cacme-tos-test");
    DataSourceWrapper tosDb = newAcmeDatabase(tosDir);
    C509AcmeResponder tosResponder = new C509AcmeResponder(env.sdk(),
        GatewayUtil.c509CsrVerifier(env.ca().securities().securityFactory(), env.popControl()),
        acmeConf(tosDir.resolve("acme-db.properties"), "[\"dns-01\"]",
            "  \"termsOfService\": \"https://example.org/tos\",\n"), tosDir.toString());
    tosResponder.start();
    try {
      KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
      kpGen.initialize(new ECGenParameterSpec("secp256r1"));
      C509AcmeClient client = newClient(kpGen.generateKeyPair(), tosResponder);
      AcmeTransport.Response resp = client.post(client.directory().newAccount(),
          new C509NewAccountPayload().setTermsOfServiceAgreed(false), false);
      assertProblem(resp, 403, "userActionRequired");
      // RFC 8555, Section 7.3.3: Link header field to the terms of service
      Assert.assertEquals("<https://example.org/tos>;rel=\"terms-of-service\"",
          resp.header("Link"));

      for (Boolean agreed : new Boolean[] {Boolean.FALSE, null}) {
        try {
          client.newAccount(null, agreed, null, false);
          Assert.fail("account without agreement must be rejected");
        } catch (AcmeClientException ex) {
          Assert.assertEquals(403, ex.httpStatus());
          assertError("userActionRequired", ex);
        }
      }
      Assert.assertEquals(C509Acme.STATUS_VALID,
          (int) client.newAccount(null, true, null, false).status());
    } finally {
      tosResponder.close();
      tosDb.close();
    }
  }

  /** An account update to the status revoked is forbidden. */
  @Test
  public void accountUpdateToRevokedIsForbidden() throws Exception {
    C509AcmeClient client = newAccountClient();
    assertProblem(client.post(client.accountUrl(),
        Map.of(1L, (long) C509Acme.STATUS_REVOKED), true), 403, "unauthorized");
  }

  /** ACME-17: POST-as-GET to a challenge does not start the validation. */
  @Test
  public void postAsGetToChallengeDoesNotStartValidation() throws Exception {
    C509AcmeClient client = newAccountClient();
    C509AcmeClient.OrderAndUrl order =
        client.newOrder(List.of(new C509Identifier("dns", domain("chall-get"))), null, null);
    String authzUrl = order.order().authorizations().get(0);
    String challUrl = client.getAuthorization(authzUrl).challenges().get(0).url();

    Assert.assertEquals(C509Acme.STATUS_PENDING, (int) client.getChallenge(challUrl).status());
    // no TXT record: a started validation would fail
    Thread.sleep(2000);
    Assert.assertEquals(C509Acme.STATUS_PENDING,
        (int) client.getAuthorization(authzUrl).status());
  }

  /** ACME-18: verification of the external account binding (EAB CWT). */
  @Test
  public void externalAccountBinding() throws Exception {
    byte[] macKey = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    byte[] kid1 = "kid-1".getBytes(StandardCharsets.UTF_8);
    Path eabDir = Files.createTempDirectory("xipki-cacme-eab-test");
    DataSourceWrapper eabDb = newAcmeDatabase(eabDir);
    C509AcmeResponder eabResponder = new C509AcmeResponder(env.sdk(),
        GatewayUtil.c509CsrVerifier(env.ca().securities().securityFactory(), env.popControl()),
        acmeConf(eabDir.resolve("acme-db.properties"), "[\"dns-01\"]",
            "  \"externalAccountRequired\": true,\n  \"eabKeys\": [{\"kid\": \"kid-1\","
            + " \"key\": \"" + Base64.getUrlEncoder().withoutPadding().encodeToString(macKey)
            + "\"}],\n"), eabDir.toString());
    eabResponder.start();
    C509AcmeResponder eabResponder2 = null;
    try {
      String url = BASE_URL + "new-account";
      KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
      kpGen.initialize(new ECGenParameterSpec("secp256r1"));
      KeyPair kp = kpGen.generateKeyPair();
      CoseKey key = CoseKey.ofPublicKey(kp.getPublic());
      C509AcmeClient client = newClient(kp, eabResponder);
      Assert.assertEquals(Boolean.TRUE, client.directory().meta().externalAccountRequired());

      // missing
      try {
        client.newAccount(null, true, null, false);
        Assert.fail("missing externalAccountBinding must be rejected");
      } catch (AcmeClientException ex) {
        Assert.assertEquals(403, ex.httpStatus());
        assertError("externalAccountRequired", ex);
      }

      // unknown kid, wrong MAC key, wrong aud, the key of another account
      CoseKey otherKey = CoseKey.ofPublicKey(kpGen.generateKeyPair().getPublic());
      Object[] invalidEabs = {
          C509EabCwt.create("kid-2".getBytes(StandardCharsets.UTF_8), macKey,
              CoseAlgorithm.HMAC256, url, key).toCbor(),
          C509EabCwt.create(kid1, new byte[32], CoseAlgorithm.HMAC256, url, key).toCbor(),
          C509EabCwt.create(kid1, macKey, CoseAlgorithm.HMAC256, BASE_URL + "new-order", key)
              .toCbor(),
          C509EabCwt.create(kid1, macKey, CoseAlgorithm.HMAC256, url, otherKey).toCbor()};
      for (Object eab : invalidEabs) {
        try {
          client.newAccount(null, true, eab, false);
          Assert.fail("invalid externalAccountBinding must be rejected");
        } catch (AcmeClientException ex) {
          Assert.assertEquals(403, ex.httpStatus());
          assertError("unauthorized", ex);
        }
      }

      // valid
      C509AccountResponse account = client.newAccount(null, true,
          C509EabCwt.create(kid1, macKey, CoseAlgorithm.HMAC256, url, key).toCbor(), false);
      Assert.assertEquals(C509Acme.STATUS_VALID, (int) account.status());
      Assert.assertNotNull("externalAccountBinding", account.externalAccountBinding());

      // one account per kid: a valid binding of another account key with the same kid,
      // the bound account in the cache
      KeyPair kp2 = kpGen.generateKeyPair();
      CoseKey key2 = CoseKey.ofPublicKey(kp2.getPublic());
      Object eab2 = C509EabCwt.create(kid1, macKey, CoseAlgorithm.HMAC256, url, key2).toCbor();
      try {
        newClient(kp2, eabResponder).newAccount(null, true, eab2, false);
        Assert.fail("second account for the kid must be rejected");
      } catch (AcmeClientException ex) {
        Assert.assertEquals(403, ex.httpStatus());
        assertError("unauthorized", ex);
      }

      // and only in the database: a new responder on the same database
      eabResponder.close();
      eabResponder2 = new C509AcmeResponder(env.sdk(),
          GatewayUtil.c509CsrVerifier(env.ca().securities().securityFactory(),
              env.popControl()),
          acmeConf(eabDir.resolve("acme-db.properties"), "[\"dns-01\"]",
              "  \"externalAccountRequired\": true,\n  \"eabKeys\": [{\"kid\": \"kid-1\","
              + " \"key\": \"" + Base64.getUrlEncoder().withoutPadding().encodeToString(macKey)
              + "\"}],\n"), eabDir.toString());
      eabResponder2.start();
      try {
        newClient(kp2, eabResponder2).newAccount(null, true, eab2, false);
        Assert.fail("second account for the kid must be rejected");
      } catch (AcmeClientException ex) {
        Assert.assertEquals(403, ex.httpStatus());
        assertError("unauthorized", ex);
      }
    } finally {
      eabResponder.close();
      if (eabResponder2 != null) {
        eabResponder2.close();
      }
      eabDb.close();
    }
  }

  private static void assertProblem(AcmeTransport.Response resp, int status, String type)
      throws Exception {
    Assert.assertEquals(status, resp.status());
    Assert.assertEquals(C509Acme.CT_PROBLEM, resp.contentType());
    C509Problem problem = C509Problem.parse(CoseUtil.decodeMap(resp.body()));
    Assert.assertEquals(problem.detail(), C509Acme.ERROR_PREFIX + type, problem.type());
  }

}
