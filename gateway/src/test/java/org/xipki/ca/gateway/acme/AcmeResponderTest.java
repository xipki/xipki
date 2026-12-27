// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.gateway.acme.type.AccountStatus;
import org.xipki.ca.gateway.acme.type.AcmeError;
import org.xipki.ca.gateway.acme.type.AuthzStatus;
import org.xipki.ca.gateway.acme.type.ChallengeStatus;
import org.xipki.ca.gateway.acme.type.OrderStatus;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.security.Securities;
import org.xipki.security.util.X509Util;
import org.xipki.util.codec.Base64;
import org.xipki.util.codec.Hex;
import org.xipki.util.codec.json.JsonBuilder;
import org.xipki.util.codec.json.JsonList;
import org.xipki.util.codec.json.JsonMap;
import org.xipki.util.codec.json.JsonParser;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.datasource.ScriptRunner;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.http.HttpConstants;
import org.xipki.util.extra.http.HttpResponse;
import org.xipki.util.extra.http.XiHttpRequest;
import org.xipki.util.io.FileOrValue;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Test of the {@link AcmeResponder} (RFC 8555) without a CA: the ACME data is stored in an
 * in-memory H2 database, and the challenges are not validated.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeResponderTest {

  private static final String HOST = "acme.example.org";

  private static final String BASE_URL = "https://" + HOST + "/acme/";

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/xipki-mgmt-cli/xipki/sql/h2/"
          + "acme-init.h2.sql";

  private static final String ERR_PREFIX = "urn:ietf:params:acme:error:";

  /** Number of the configured keys for the external account binding, one per account. */
  private static final int NUM_EAB_KIDS = 100;

  private static final AtomicInteger EAB_KID_COUNTER = new AtomicInteger();

  private static final byte[] EAB_KEY = "0123456789abcdef0123456789abcdef"
      .getBytes(StandardCharsets.US_ASCII);

  private static Securities securities;

  private static DataSourceWrapper acmeDatasource;

  private static AcmeResponder responder;

  private static final String TOS_URL = "https://example.org/tos";

  /** Responder with terms of service and without external account binding. */
  private static AcmeResponder tosResponder;

  /** The responder which receives the requests. */
  private static AcmeResponder target;

  private static AcmeRepo repo;

  /** The NonceManager saves the nonces in the file .nonces of the working directory. */
  private static final Path NONCE_FILE = Paths.get(".nonces");

  private static boolean nonceFileExisted;

  /**
   * An ACME client with its account key.
   */
  private static final class Client {

    private final KeyPair keyPair;

    private final Map<String, String> jwk;

    private String accountUrl;

    private String ordersUrl;

    Client() throws Exception {
      KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
      kpGen.initialize(new ECGenParameterSpec("secp256r1"));
      keyPair = kpGen.generateKeyPair();
      ECPublicKey pub = (ECPublicKey) keyPair.getPublic();
      jwk = new HashMap<>();
      jwk.put("kty", "EC");
      jwk.put("crv", "P-256");
      jwk.put("x", b64(unsigned32(pub.getW().getAffineX())));
      jwk.put("y", b64(unsigned32(pub.getW().getAffineY())));
    }

  }

  /**
   * A response: status code, headers and the body as JSON (if any).
   */
  private static final class Resp {

    private final int status;

    private final Map<String, List<String>> headers;

    private final byte[] body;

    private final JsonMap json;

    Resp(HttpResponse resp) throws Exception {
      this.status = resp.statusCode();
      this.headers = resp.headers();
      this.body = resp.body();
      String ct = resp.contentType();
      this.json = (body != null && body.length > 0 && ct != null && ct.contains("json"))
          ? JsonParser.parseMap(body, false) : null;
    }

    List<String> headers(String name) {
      List<String> ret = new ArrayList<>();
      for (Map.Entry<String, List<String>> e : headers.entrySet()) {
        if (e.getKey().equalsIgnoreCase(name)) {
          ret.addAll(e.getValue());
        }
      }
      return ret;
    }

    String header(String name) {
      for (Map.Entry<String, List<String>> e : headers.entrySet()) {
        if (e.getKey().equalsIgnoreCase(name) && !e.getValue().isEmpty()) {
          return e.getValue().get(0);
        }
      }
      return null;
    }

    String problemType() throws Exception {
      return json == null ? null : json.getString("type");
    }

  }

  @BeforeClass
  public static void init() throws Exception {
    nonceFileExisted = Files.exists(NONCE_FILE);
    securities = new Securities();
    securities.init();

    Path workDir = Files.createTempDirectory("xipki-acme-test");
    Path dbConf = workDir.resolve("acme-db.properties");
    Files.write(dbConf, ("dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:acme_" + UUID.randomUUID().toString().replace("-", "")
        + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n").getBytes(StandardCharsets.UTF_8));
    acmeDatasource = new DataSourceFactory().createDataSource("acme-test",
        FileOrValue.ofFile(dbConf.toString()));
    ScriptRunner.runScript(acmeDatasource, Paths.get(SQL_SCRIPT).toString(),
        workDir.resolve("acme-init.log"), workDir.resolve("acme-init.error.log"));

    // no CA: the SDK client is never answered
    SdkClient sdk = new SdkClient("http://127.0.0.1:1/ca/", null, null);
    PopControl popControl = new PopControl(new GatewayConf.PopControlConf(null, null, null));
    responder = new AcmeResponder(sdk, securities.securityFactory(), popControl,
        acmeConf(dbConf, "  \"externalAccountRequired\": true,\n"
            + "  \"externalAccountKeys\": [" + eabKeysConf() + "],\n"));
    tosResponder = new AcmeResponder(sdk, securities.securityFactory(), popControl,
        acmeConf(dbConf, "  \"termsOfService\": \"" + TOS_URL + "\",\n"));
    target = responder;

    Field field = AcmeResponder.class.getDeclaredField("repo");
    field.setAccessible(true);
    repo = (AcmeRepo) field.get(responder);
  }

  private static AcmeProtocolConf.Acme acmeConf(Path dbConf, String extraFields)
      throws Exception {
    String conf = "{\n"
        + "  \"baseUrl\": \"" + BASE_URL + "\",\n"
        + "  \"dbConf\": \"" + dbConf.toAbsolutePath().toString().replace("\\", "/") + "\",\n"
        + "  \"challengeTypes\": [\"dns-01\"],\n"
        + extraFields
        + "  \"caProfiles\": [{\"keyTypes\": [\"1.2.840.10045.2.1\"],"
        + " \"ca\": \"myca\", \"tlsProfile\": \"tls\"}]\n"
        + "}\n";
    return AcmeProtocolConf.Acme.parse(JsonParser.parseMap(conf, false));
  }

  private static String eabKeysConf() {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < NUM_EAB_KIDS; i++) {
      if (i > 0) {
        sb.append(", ");
      }
      sb.append("{\"kid\": \"").append(kid(i)).append("\", \"key\": \"").append(b64(EAB_KEY))
          .append("\"}");
    }
    return sb.toString();
  }

  /** The key identifiers contain '_', a wildcard in SQL LIKE. */
  private static String kid(int index) {
    return "eab_kid-" + index;
  }

  /** A key identifier which has not been used yet. */
  private static String nextKid() {
    int index = EAB_KID_COUNTER.getAndIncrement();
    Assert.assertTrue("too few EAB keys", index < NUM_EAB_KIDS);
    return kid(index);
  }

  @AfterClass
  public static void shutdown() throws Exception {
    if (responder != null) {
      responder.close();
    }
    if (tosResponder != null) {
      tosResponder.close();
    }
    if (acmeDatasource != null) {
      acmeDatasource.close();
    }
    if (securities != null) {
      securities.close();
    }
    if (!nonceFileExisted) {
      Files.deleteIfExists(NONCE_FILE);
    }
  }

  // ----- ACME-18: external account binding -----

  @Test
  public void externalAccountBinding() throws Exception {
    Client client = new Client();
    String url = BASE_URL + "new-account";
    String kid = nextKid();

    // no binding
    assertProblem(postJwk(client, url, newAccountPayload(null)), 403, "externalAccountRequired");

    // wrong MAC key
    JsonMap eab = eab(client.jwk, url, kid, "HS256",
        "fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.US_ASCII));
    assertProblem(postJwk(client, url, newAccountPayload(eab)), 403, "unauthorized");

    // unknown key identifier
    eab = eab(client.jwk, url, "unknown-kid", "HS256", EAB_KEY);
    assertProblem(postJwk(client, url, newAccountPayload(eab)), 403, "unauthorized");

    // the binding is for another account key
    eab = eab(new Client().jwk, url, kid, "HS256", EAB_KEY);
    assertProblem(postJwk(client, url, newAccountPayload(eab)), 403, "unauthorized");

    // other url
    eab = eab(client.jwk, BASE_URL + "new-order", kid, "HS256", EAB_KEY);
    assertProblem(postJwk(client, url, newAccountPayload(eab)), 403, "unauthorized");

    // no MAC algorithm
    eab = eab(client.jwk, url, kid, "ES256", EAB_KEY);
    assertProblem(postJwk(client, url, newAccountPayload(eab)), 400, "malformed");

    // valid, also with HS512
    eab = eab(client.jwk, url, kid, "HS512", EAB_KEY);
    Resp resp = postJwk(client, url, newAccountPayload(eab));
    Assert.assertEquals(201, resp.status);
    Assert.assertNotNull(resp.json.getMap("externalAccountBinding"));

    // the same account again: the existing account is returned
    Assert.assertEquals(200, postJwk(client, url, newAccountPayload(eab)).status);

    // the key is bound to the account, another account cannot use it
    Client other = new Client();
    eab = eab(other.jwk, url, kid, "HS256", EAB_KEY);
    assertProblem(postJwk(other, url, newAccountPayload(eab)), 403, "unauthorized");
  }

  /** One account per key, also for the accounts in the database. */
  @Test
  public void eabKidOfAccountsInDatabase() throws Exception {
    AcmeDataSource dataSource = new AcmeDataSource(acmeDatasource);
    AcmeAccount account = new AcmeAccount(new SecureRandom().nextLong(), dataSource);
    account.setJwk(new Client().jwk);
    account.setStatus(AccountStatus.valid);
    account.setEabKid("db_kid-1");
    dataSource.addNewAccount(account);

    Assert.assertTrue(dataSource.hasAccountForEabKid("db_kid-1"));
    // '_' is not a wildcard
    Assert.assertFalse(dataSource.hasAccountForEabKid("dbXkid-1"));
    Assert.assertFalse(dataSource.hasAccountForEabKid("db_kid-"));
    Assert.assertFalse(dataSource.hasAccountForEabKid("db_kid-12"));

    // the field is read back
    Assert.assertEquals("db_kid-1", dataSource.getAccount(account.id()).eabKid());
  }

  /** Accounts stored by 6.7.2 or older: JWK_SHA256 covers all members of the JWK. */
  @Test
  public void accountWithOldJwkSha256() throws Exception {
    AcmeDataSource dataSource = new AcmeDataSource(acmeDatasource);
    for (boolean byId : new boolean[] {true, false}) {
      Map<String, String> jwk = new HashMap<>(new Client().jwk);
      String sha256 = AcmeUtils.jwkSha256(jwk);
      jwk.put("alg", "ES256");
      Assert.assertEquals(sha256, AcmeUtils.jwkSha256(jwk));
      String oldSha256 = AcmeUtils.oldJwkSha256(jwk);
      Assert.assertNotEquals(sha256, oldSha256);

      AcmeAccount account = new AcmeAccount(new SecureRandom().nextLong(), dataSource);
      account.setJwk(jwk);
      account.setJwkSha256(oldSha256);
      account.setStatus(AccountStatus.valid);
      dataSource.addNewAccount(account);

      AcmeAccount found = byId ? dataSource.getAccount(account.id())
          : dataSource.getAccountForJwk(jwk);
      Assert.assertNotNull("byId=" + byId, found);
      Assert.assertEquals(account.id(), found.id());
      Assert.assertEquals(sha256, found.getJwkSha256());

      // the database is updated
      Assert.assertEquals(sha256, acmeDatasource.getFirstStringValue(null, "ACCOUNT",
          "JWK_SHA256", "ID=" + account.id()));
    }
  }

  /** All accounts are updated at the start: found also with a JWK without the optional member. */
  @Test
  public void updateOldJwkSha256s() throws Exception {
    AcmeDataSource dataSource = new AcmeDataSource(acmeDatasource);
    // accounts of the other tests
    dataSource.updateOldJwkSha256s(1000);

    Map<Long, Map<String, String>> jwks = new HashMap<>();
    for (int i = 0; i < 5; i++) {
      Map<String, String> jwk = new Client().jwk;
      Map<String, String> oldJwk = new HashMap<>(jwk);
      oldJwk.put("alg", "ES256");
      long id = new SecureRandom().nextLong();
      jwks.put(id, jwk);

      AcmeAccount account = new AcmeAccount(id, dataSource);
      account.setJwk(oldJwk);
      account.setJwkSha256(AcmeUtils.oldJwkSha256(oldJwk));
      account.setStatus(AccountStatus.valid);
      dataSource.addNewAccount(account);
      Assert.assertNull(dataSource.getAccountForJwk(jwk));
    }

    // several pages
    Assert.assertEquals(5, dataSource.updateOldJwkSha256s(2));
    Assert.assertEquals(0, dataSource.updateOldJwkSha256s(2));
    for (Map.Entry<Long, Map<String, String>> entry : jwks.entrySet()) {
      Assert.assertEquals(entry.getKey().longValue(),
          dataSource.getAccountForJwk(entry.getValue()).id());
    }
  }

  @Test
  public void invalidEabKidInConfiguration() {
    Assert.assertThrows(Exception.class, () -> AcmeProtocolConf.ExternalAccountKey.parse(
        JsonParser.parseMap("{\"kid\": \"a%b\", \"key\": \"" + b64(EAB_KEY) + "\"}", false)));
  }

  @Test
  public void directoryRequiresExternalAccount() throws Exception {
    Resp resp = call("GET", "/directory", null, null);
    Assert.assertEquals(200, resp.status);
    Assert.assertEquals(Boolean.TRUE,
        resp.json.getMap("meta").getBool("externalAccountRequired"));
  }

  // ----- ACME-16: termsOfServiceAgreed false without terms of service -----

  @Test
  public void termsOfServiceAgreedFalseWithoutTermsOfService() throws Exception {
    Client client = new Client();
    String url = BASE_URL + "new-account";
    JsonMap payload = newAccountPayload(eab(client.jwk, url, nextKid(), "HS256", EAB_KEY))
        .put("termsOfServiceAgreed", false);
    Assert.assertEquals(201, postJwk(client, url, payload).status);
  }

  // ----- ACME-5, ACME-6, ACME-9, ACME-10, ACME-15 -----

  @Test
  public void urlMismatchIsUnauthorized() throws Exception {
    Client client = newAccount();
    Resp resp = post(client, BASE_URL + "new-order", "/orders/xyz",
        newOrderPayload("a.example.org"), "ES256");
    assertProblem(resp, 403, "unauthorized");
  }

  @Test
  public void badSignatureAlgorithmHasAlgorithms() throws Exception {
    Client client = newAccount();
    Resp resp = post(client, BASE_URL + "new-order", "/new-order",
        newOrderPayload("a.example.org"), "XS256");
    assertProblem(resp, 400, "badSignatureAlgorithm");
    List<String> algorithms = resp.json.getStringList("algorithms");
    Assert.assertNotNull("algorithms", algorithms);
    Assert.assertTrue(algorithms.toString(), algorithms.contains("ES256"));
  }

  @Test
  public void errorsHaveProblemAndNonce() throws Exception {
    // 405 for GET to a resource other than directory and newNonce (RFC 8555, Section 6.3)
    Resp resp = call("GET", "/new-account", null, null);
    assertProblem(resp, 405, "malformed");
    Assert.assertNotNull("Replay-Nonce", resp.header("Replay-Nonce"));

    // 404
    resp = call("GET", "/no-such-command", null, null);
    assertProblem(resp, 404, "malformed");
    Assert.assertNotNull("Replay-Nonce", resp.header("Replay-Nonce"));

    // badNonce (RFC 8555, Section 6.5: MUST include Replay-Nonce)
    Client client = newAccount();
    String url = BASE_URL + "new-order";
    JsonMap protected_ = new JsonMap().put("alg", "ES256").put("nonce", "AAAAAAAAAAAAAAAAAAAAAA")
        .put("url", url).put("kid", client.accountUrl);
    resp = call("POST", "/new-order", "application/jose+json",
        jws(client, protected_, newOrderPayload("a.example.org")));
    assertProblem(resp, 400, "badNonce");
    Assert.assertNotNull("Replay-Nonce", resp.header("Replay-Nonce"));
  }

  // ----- ACME-7: wildcard -----

  @Test
  public void wildcardAuthorization() throws Exception {
    Client client = newAccount();
    Resp order = newOrder(client, "*.wild.example.org");
    Assert.assertEquals(201, order.status);
    JsonList identifiers = order.json.getList("identifiers");
    Assert.assertEquals("*.wild.example.org", identifiers.toMapList().get(0).getString("value"));

    Resp authz = postAsGet(client, order.json.getStringList("authorizations").get(0));
    Assert.assertEquals(200, authz.status);
    Assert.assertEquals("wild.example.org", authz.json.getMap("identifier").getString("value"));
    Assert.assertEquals(Boolean.TRUE, authz.json.getBool("wildcard"));

    // a non-wildcard authorization has no field wildcard
    order = newOrder(client, "plain.example.org");
    authz = postAsGet(client, order.json.getStringList("authorizations").get(0));
    Assert.assertNull(authz.json.getBool("wildcard"));
  }

  @Test
  public void authzStoredByFormerVersionsIsConverted() throws Exception {
    String json = "{\"subId\": 1, \"identifier\": {\"type\": \"dns\","
        + " \"value\": \"*.old.example.org\"}, \"status\": \"pending\","
        + " \"expires\": " + Instant.now().getEpochSecond() + "}";
    AcmeAuthz authz = AcmeAuthz.parse(JsonParser.parseMap(json, false));
    Assert.assertEquals("old.example.org", authz.identifier().value());
    Assert.assertTrue(authz.wildcard());
    Assert.assertEquals("*.old.example.org", authz.orderIdentifier().value());
  }

  // ----- ACME-4: ownership -----

  @Test
  public void otherAccountCannotAccessOrder() throws Exception {
    Client owner = newAccount();
    Resp order = newOrder(owner, "owned.example.org");
    String orderUrl = order.header("Location");
    String authzUrl = order.json.getStringList("authorizations").get(0);
    String finalizeUrl = order.json.getString("finalize");
    String challUrl = postAsGet(owner, authzUrl).json.getList("challenges").toMapList()
        .get(0).getString("url");

    Client other = newAccount();
    assertProblem(postAsGet(other, orderUrl), 404, "malformed");
    assertProblem(postAsGet(other, authzUrl), 404, "malformed");
    assertProblem(postAsGet(other, challUrl), 404, "malformed");
    assertProblem(postAsGet(other, orderUrl.replace("/order/", "/cert/")), 404, "malformed");
    assertProblem(postKid(other, finalizeUrl, new JsonMap().put("csr", "AAAA")), 404,
        "malformed");
    // the deactivation is also refused
    assertProblem(postKid(other, authzUrl, new JsonMap().put("status", "deactivated")), 404,
        "malformed");

    // the owner can access them
    Assert.assertEquals(200, postAsGet(owner, orderUrl).status);
    Assert.assertEquals(200, postAsGet(owner, authzUrl).status);
    Assert.assertEquals(200, postAsGet(owner, challUrl).status);
  }

  // ----- ACME-17: POST-as-GET does not start the validation -----

  @Test
  public void postAsGetDoesNotStartValidation() throws Exception {
    Client client = newAccount();
    Resp order = newOrder(client, "chall.example.org");
    String authzUrl = order.json.getStringList("authorizations").get(0);
    String challUrl = postAsGet(client, authzUrl).json.getList("challenges").toMapList()
        .get(0).getString("url");

    Resp chall = postAsGet(client, challUrl);
    Assert.assertEquals(200, chall.status);
    Assert.assertEquals(ChallengeStatus.pending.name(), chall.json.getString("status"));

    chall = postKid(client, challUrl, new JsonMap());
    Assert.assertEquals(200, chall.status);
    Assert.assertEquals(ChallengeStatus.processing.name(), chall.json.getString("status"));
  }

  // ----- ACME-14 and ACME-12: deactivation, finalizing an invalid order -----

  @Test
  public void deactivateAuthorization() throws Exception {
    Client client = newAccount();
    Resp order = newOrder(client, "deact.example.org");
    String orderUrl = order.header("Location");
    String authzUrl = order.json.getStringList("authorizations").get(0);

    // only the status deactivated may be set
    assertProblem(postKid(client, authzUrl, new JsonMap().put("status", "valid")), 400,
        "malformed");

    Resp authz = postKid(client, authzUrl, new JsonMap().put("status", "deactivated"));
    Assert.assertEquals(200, authz.status);
    Assert.assertEquals(AuthzStatus.deactivated.name(), authz.json.getString("status"));
    Assert.assertEquals(AuthzStatus.deactivated.name(),
        postAsGet(client, authzUrl).json.getString("status"));

    // a deactivated authorization cannot be deactivated again
    assertProblem(postKid(client, authzUrl, new JsonMap().put("status", "deactivated")), 403,
        "unauthorized");

    // the order is invalid, finalizing it gets orderNotReady
    Resp finalize = postKid(client, order.json.getString("finalize"),
        new JsonMap().put("csr", "AAAA"));
    assertProblem(finalize, 403, "orderNotReady");
    Assert.assertEquals("invalid", postAsGet(client, orderUrl).json.getString("status"));
  }

  // ----- ACME-8: revocation by an account with the authorizations -----

  @Test
  public void revokeWithAuthorizations() throws Exception {
    Client owner = newAccount();
    Resp ownerOrder = newOrder(owner, "revoke.example.org");
    long ownerOrderId = orderId(ownerOrder.header("Location"));
    byte[] cert = newCert("revoke.example.org");
    repo.getOrder(ownerOrderId).setCert(cert);

    JsonMap revokePayload = new JsonMap().put("certificate", b64(cert));
    String revokeUrl = BASE_URL + "revoke-cert";

    // an account without authorizations
    Client stranger = newAccount();
    assertProblem(postKid(stranger, revokeUrl, revokePayload), 403, "unauthorized");

    // an account with a pending authorization
    Client holder = newAccount();
    Resp holderOrder = newOrder(holder, "revoke.example.org");
    assertProblem(postKid(holder, revokeUrl, revokePayload), 403, "unauthorized");

    // with a valid authorization, the request is passed to the CA (not available here)
    AcmeOrder order = repo.getOrder(orderId(holderOrder.header("Location")));
    order.authzs().get(0).setStatus(AuthzStatus.valid);
    assertProblem(postKid(holder, revokeUrl, revokePayload), 500, "serverInternal");
  }

  // ----- 403 instead of 401 and 400, Link to the terms of service -----

  @Test
  public void deactivatedAccountIsUnauthorized() throws Exception {
    Client client = newAccount();
    Resp resp = postKid(client, client.accountUrl, new JsonMap().put("status", "deactivated"));
    Assert.assertEquals(200, resp.status);
    // RFC 8555, Section 7.3.6: 401
    assertProblem(postKid(client, BASE_URL + "new-order", newOrderPayload("deact.example.org")),
        401, "unauthorized");
  }

  @Test
  public void accountStatusRevokedIsForbidden() throws Exception {
    Client client = newAccount();
    assertProblem(postKid(client, client.accountUrl, new JsonMap().put("status", "revoked")),
        403, "unauthorized");
  }

  @Test
  public void revokeWithOtherCertificateKeyIsForbidden() throws Exception {
    // signed with a jwk which is not the key of the certificate
    Client client = new Client();
    JsonMap payload = new JsonMap().put("certificate", b64(newCert("jwk.example.org")));
    assertProblem(postJwk(client, BASE_URL + "revoke-cert", payload), 403, "unauthorized");
  }

  @Test
  public void revokeUnknownCertificateIsForbidden() throws Exception {
    Client client = newAccount();
    JsonMap payload = new JsonMap().put("certificate", b64(newCert("unknown.example.org")));
    assertProblem(postKid(client, BASE_URL + "revoke-cert", payload), 403, "unauthorized");
  }

  @Test
  public void termsOfServiceNotAgreed() throws Exception {
    target = tosResponder;
    try {
      String url = BASE_URL + "new-account";
      String tosLink = "<" + TOS_URL + ">;rel=\"terms-of-service\"";

      Client client = new Client();
      Resp resp = postJwk(client, url, new JsonMap());
      assertProblem(resp, 403, "userActionRequired");
      Assert.assertTrue(resp.headers("Link").toString(), resp.headers("Link").contains(tosLink));

      resp = postJwk(client, url, new JsonMap().put("termsOfServiceAgreed", false));
      assertProblem(resp, 403, "userActionRequired");
      Assert.assertTrue(resp.headers("Link").contains(tosLink));

      // other errors have no link to the terms of service
      resp = postJwk(client, BASE_URL + "new-order", new JsonMap());
      Assert.assertTrue(resp.status >= 400);
      Assert.assertFalse(resp.headers("Link").contains(tosLink));

      resp = postJwk(client, url, new JsonMap().put("termsOfServiceAgreed", true));
      Assert.assertEquals(201, resp.status);
      Assert.assertTrue(resp.json.getBool("termsOfServiceAgreed"));
    } finally {
      target = responder;
    }
  }

  // ----- ACME-19: the orders of an account -----

  @Test
  public void ordersOfAccount() throws Exception {
    Client client = newAccount();
    String order1 = newOrder(client, "orders1.example.org").header("Location");
    String order2 = newOrder(client, "orders2.example.org").header("Location");
    // order1 is also written to the database, and is still in the cache
    repo.getAccount(orderId(client.accountUrl)).flush();
    repo.getOrder(orderId(order1)).flush();

    Resp resp = postAsGet(client, client.ordersUrl);
    Assert.assertEquals(200, resp.status);
    List<String> orders = resp.json.getStringList("orders");
    Assert.assertEquals(orders.toString(), 2, orders.size());
    Assert.assertTrue(orders.contains(order1));
    Assert.assertTrue(orders.contains(order2));

    // the orders of other accounts are not accessible
    assertProblem(postAsGet(newAccount(), client.ordersUrl), 404, "accountDoesNotExist");
  }

  /** The URL of the orders list without the account ID. */
  @Test
  public void ordersWithoutAccountIdIsNotFound() throws Exception {
    Client client = newAccount();
    assertProblem(postAsGet(client, BASE_URL + "orders"), 404, "accountDoesNotExist");
    assertProblem(postAsGet(client, BASE_URL + "orders/"), 404, "accountDoesNotExist");
  }

  // ----- the orders in the database -----

  /** The CA and the profile set by finalize are saved, also if the order has a notAfter. */
  @Test
  public void certReqMetaOfOrderWithNotAfterIsSaved() throws Exception {
    String domain = "notafter.example.org";
    Instant notAfter = Instant.now().plus(5, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
    Client client = newAccount();
    Resp resp = postKid(client, BASE_URL + "new-order",
        newOrderPayload(domain).put("notAfter", notAfter.toString()));
    Assert.assertEquals(201, resp.status);

    // the validated order is written to the database before it is finalized
    repo.getAccount(orderId(client.accountUrl)).flush();
    AcmeOrder order = repo.getOrder(orderId(resp.header("Location")));
    order.authzs().get(0).setStatus(AuthzStatus.valid);
    order.flush();
    Assert.assertEquals(OrderStatus.ready, order.status());

    resp = postKid(client, resp.json.getString("finalize"),
        new JsonMap().put("csr", b64(newCsr(domain))));
    Assert.assertEquals(200, resp.status);
    order.flush();

    AcmeOrder saved = new AcmeDataSource(acmeDatasource).getOrder(order.id());
    Assert.assertEquals(OrderStatus.processing, saved.status());
    Assert.assertEquals(notAfter, saved.certReqMeta().notAfter());
    Assert.assertEquals("myca", saved.certReqMeta().ca());
    Assert.assertEquals("tls", saved.certReqMeta().certProfile());
  }

  /** The certificate of an order which is not in the cache, e.g. after a restart. */
  @Test
  public void downloadCertOfOrderInDatabase() throws Exception {
    Client client = newAccount();
    Resp resp = newOrder(client, "download.example.org");
    String certUrl = resp.header("Location").replace("/order/", "/cert/");
    byte[] cert = newCert("download.example.org");
    AcmeOrder order = repo.getOrder(orderId(resp.header("Location")));
    order.setCert(cert);
    order.setStatus(OrderStatus.valid);
    repo.getAccount(orderId(client.accountUrl)).flush();
    order.flush();

    // the other responder has the same database, but its own cache. There is no CA in this test:
    // provide the CA certificate.
    Field field = AcmeResponder.class.getDeclaredField("cacertsMap");
    field.setAccessible(true);
    @SuppressWarnings("unchecked")
    Map<String, byte[][]> cacerts = (Map<String, byte[][]>) field.get(tosResponder);
    byte[] caCert = newCert("ca.example.org");
    cacerts.put(Hex.encode(X509Util.extractCertIssuer(cert)), new byte[][]{caCert});

    target = tosResponder;
    try {
      resp = postAsGet(client, certUrl);
      Assert.assertEquals("status, problem " + resp.problemType(), 200, resp.status);
      Assert.assertEquals(X509Util.encodeCertificates(new byte[][]{cert, caCert}),
          new String(resp.body, StandardCharsets.UTF_8));
    } finally {
      target = responder;
    }
  }

  // ----- ACME-13: identifiers in the CSR -----

  @Test
  public void csrIdentifiers() throws Exception {
    List<String> ids = Arrays.asList("a.example.org", "b.example.org");
    GeneralNames sanAb = sans("a.example.org", "b.example.org");

    // SAN only, CN and SAN
    Assert.assertEquals("a.example.org", AcmeResponder.checkCsrIdentifiers(ids, null, sanAb));
    Assert.assertEquals("a.example.org",
        AcmeResponder.checkCsrIdentifiers(ids, "b.example.org", sanAb));
    // the commonName holds one identifier, the SAN the other one
    Assert.assertEquals("b.example.org", AcmeResponder.checkCsrIdentifiers(ids, "a.example.org",
        sans("b.example.org")));
    // commonName only, without SAN
    Assert.assertNull(AcmeResponder.checkCsrIdentifiers(
        List.of("a.example.org"), "a.example.org", null));

    assertBadCsr(ids, "a.example.org", null);        // missing identifier
    assertBadCsr(ids, null, null);                   // no identifier
    assertBadCsr(ids, "c.example.org", sanAb);       // other commonName
    assertBadCsr(ids, null, sans("a.example.org", "b.example.org", "c.example.org"));
  }

  private static void assertBadCsr(List<String> ids, String cn, GeneralNames sans) {
    AcmeProtocolException ex = Assert.assertThrows(AcmeProtocolException.class,
        () -> AcmeResponder.checkCsrIdentifiers(ids, cn, sans));
    Assert.assertEquals(AcmeError.badCSR, ex.acmeError());
  }

  private static GeneralNames sans(String... names) {
    GeneralName[] gns = new GeneralName[names.length];
    for (int i = 0; i < names.length; i++) {
      gns[i] = new GeneralName(GeneralName.dNSName, new DERIA5String(names[i]));
    }
    return new GeneralNames(gns);
  }

  // ----- helpers -----

  private static Client newAccount() throws Exception {
    Client client = new Client();
    String url = BASE_URL + "new-account";
    Resp resp = postJwk(client, url,
        newAccountPayload(eab(client.jwk, url, nextKid(), "HS256", EAB_KEY)));
    Assert.assertEquals(201, resp.status);
    client.accountUrl = resp.header("Location");
    client.ordersUrl = resp.json.getString("orders");
    Assert.assertNotNull("Location", client.accountUrl);
    return client;
  }

  private static Resp newOrder(Client client, String dnsName) throws Exception {
    Resp resp = postKid(client, BASE_URL + "new-order", newOrderPayload(dnsName));
    Assert.assertEquals(201, resp.status);
    return resp;
  }

  private static JsonMap newOrderPayload(String dnsName) {
    JsonList identifiers = new JsonList();
    identifiers.add(new JsonMap().put("type", "dns").put("value", dnsName));
    return new JsonMap().put("identifiers", identifiers);
  }

  private static JsonMap newAccountPayload(JsonMap eab) {
    JsonMap payload = new JsonMap();
    if (eab != null) {
      payload.put("externalAccountBinding", eab);
    }
    return payload;
  }

  /** The external account binding (RFC 8555, Section 7.3.4). */
  private static JsonMap eab(Map<String, String> jwk, String url, String kid, String alg,
                             byte[] key) throws Exception {
    String protected_ = b64(JsonBuilder.toJson(new JsonMap().put("alg", alg).put("kid", kid)
        .put("url", url)).getBytes(StandardCharsets.UTF_8));
    String payload = b64(JsonBuilder.toJson(new JsonMap(jwk)).getBytes(StandardCharsets.UTF_8));
    String macAlgo = "HS512".equals(alg) ? "HmacSHA512" : "HmacSHA256";
    Mac mac = Mac.getInstance(macAlgo);
    mac.init(new SecretKeySpec(key, macAlgo));
    byte[] sig = mac.doFinal((protected_ + "." + payload).getBytes(StandardCharsets.US_ASCII));
    return new JsonMap().put("protected", protected_).put("payload", payload)
        .put("signature", b64(sig));
  }

  private static long orderId(String orderUrl) {
    String id = orderUrl.substring(orderUrl.lastIndexOf('/') + 1);
    byte[] bytes = Base64.decodeFast(id);
    long v = 0;
    for (int i = 7; i >= 0; i--) {
      v = (v << 8) | (bytes[i] & 0xFF);
    }
    return v;
  }

  private static Resp postJwk(Client client, String url, JsonMap payload) throws Exception {
    JsonMap protected_ = new JsonMap().put("alg", "ES256").put("nonce", newNonce())
        .put("url", url).putStringMap("jwk", client.jwk);
    return call("POST", path(url), "application/jose+json", jws(client, protected_, payload));
  }

  private static Resp postKid(Client client, String url, JsonMap payload) throws Exception {
    return post(client, url, path(url), payload, "ES256");
  }

  private static Resp postAsGet(Client client, String url) throws Exception {
    return post(client, url, path(url), null, "ES256");
  }

  /**
   * POST signed with the account key.
   * @param url the url in the protected header.
   * @param path the path of the request.
   * @param payload the payload, {@code null} for POST-as-GET.
   */
  private static Resp post(Client client, String url, String path, JsonMap payload, String alg)
      throws Exception {
    JsonMap protected_ = new JsonMap().put("alg", alg).put("nonce", newNonce())
        .put("url", url).put("kid", client.accountUrl);
    return call("POST", path, "application/jose+json", jws(client, protected_, payload));
  }

  private static byte[] jws(Client client, JsonMap protected_, JsonMap payload) throws Exception {
    String protectedB64 = b64(JsonBuilder.toJson(protected_).getBytes(StandardCharsets.UTF_8));
    String payloadB64 = payload == null ? ""
        : b64(JsonBuilder.toJson(payload).getBytes(StandardCharsets.UTF_8));
    Signature sig = Signature.getInstance("SHA256withECDSA");
    sig.initSign(client.keyPair.getPrivate());
    sig.update((protectedB64 + "." + payloadB64).getBytes(StandardCharsets.US_ASCII));
    byte[] sigValue = org.xipki.util.codec.asn1.Asn1Util.dsaSigX962ToPlain(sig.sign(), 32);
    return JsonBuilder.toJson(new JsonMap().put("protected", protectedB64)
        .put("payload", payloadB64).put("signature", b64(sigValue)))
        .getBytes(StandardCharsets.UTF_8);
  }

  private static String newNonce() throws Exception {
    Resp resp = call("HEAD", "/new-nonce", null, null);
    Assert.assertEquals(200, resp.status);
    return resp.header("Replay-Nonce");
  }

  private static String path(String url) {
    return url.substring(BASE_URL.length() - 1);
  }

  private static Resp call(String method, String path, String contentType, byte[] body)
      throws Exception {
    TestRequest req = new TestRequest(method, path, contentType, body);
    return new Resp(target.service(req, body, new AuditEvent("acme-test")));
  }

  private static void assertProblem(Resp resp, int status, String type) throws Exception {
    String detail = resp.json == null ? null
        : resp.json.getString("type") + ": " + resp.json.getString("detail");
    Assert.assertEquals("status, problem " + detail, status, resp.status);
    Assert.assertEquals(ERR_PREFIX + type, resp.problemType());
  }

  private static byte[] newCert(String dnsName) throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = kpGen.generateKeyPair();
    X500Name name = new X500Name("CN=" + dnsName);
    Instant now = Instant.now();
    X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name("CN=myca"),
        BigInteger.valueOf(now.toEpochMilli()), Date.from(now),
        Date.from(now.plus(1, ChronoUnit.DAYS)), name, kp.getPublic());
    builder.addExtension(Extension.subjectAlternativeName, false, sans(dnsName));
    return builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate()))
        .getEncoded();
  }

  /** A PKCS#10 request with the name in the SubjectAltName. */
  private static byte[] newCsr(String dnsName) throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = kpGen.generateKeyPair();
    return new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=" + dnsName),
        kp.getPublic())
        .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, new Extensions(
            Extension.create(Extension.subjectAlternativeName, false, sans(dnsName))))
        .build(new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate()))
        .getEncoded();
  }

  private static String b64(byte[] bytes) {
    return Base64.getUrlNoPaddingEncoder().encodeToString(bytes);
  }

  private static byte[] unsigned32(BigInteger v) {
    byte[] bytes = v.toByteArray();
    byte[] ret = new byte[32];
    int len = Math.min(bytes.length, 32);
    System.arraycopy(bytes, bytes.length - len, ret, 32 - len, len);
    return ret;
  }

  /**
   * A request to the responder, as passed by the servlet.
   */
  private static final class TestRequest implements XiHttpRequest {

    private final String method;

    private final String contentType;

    private final byte[] body;

    private final Map<String, Object> attributes = new HashMap<>();

    TestRequest(String method, String path, String contentType, byte[] body) {
      this.method = method;
      this.contentType = contentType;
      this.body = body;
      attributes.put(HttpConstants.ATTR_XIPKI_PATH, path);
    }

    @Override
    public String getHeader(String headerName) {
      return "Host".equalsIgnoreCase(headerName) ? HOST : null;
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
      return "/acme";
    }

    @Override
    public String getContentType() {
      return contentType;
    }

    @Override
    public Object getAttribute(String name) {
      return attributes.get(name);
    }

    @Override
    public String getRequestURI() {
      return "/acme" + attributes.get(HttpConstants.ATTR_XIPKI_PATH);
    }

    @Override
    public InputStream getInputStream() {
      return new ByteArrayInputStream(body == null ? new byte[0] : body);
    }

    @Override
    public void setAttribute(String name, String value) {
      attributes.put(name, value);
    }

    @Override
    public String getContextPath() {
      return "/acme";
    }

    @Override
    public X509Certificate[] getCertificateChain() {
      return null;
    }

  }

}
