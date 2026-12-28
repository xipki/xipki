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
import org.xipki.c509.csr.C509CertificationRequestBuilder;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.c509.C509AcmeCertUtil;
import org.xipki.ca.gateway.acme.c509.C509AcmeResponder;
import org.xipki.ca.gateway.test.FakeDnsServer;
import org.xipki.ca.gateway.test.TestHttpRequest;
import org.xipki.codec.json.JsonParser;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.acme.c509.C509AccountResponse;
import org.xipki.pkix.acme.c509.C509Acme;
import org.xipki.pkix.acme.c509.C509Identifier;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;

import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Tests of the CBOR ACME client {@link C509AcmeClient} (draft-liao-acme-c509) through its
 * {@link org.xipki.acme.client.AcmeClient} operations against the ACME server
 * {@link C509AcmeResponder} with a real C509 CA, see {@link GatewayTestEnv}. The same tests as
 * {@code X509AcmeClientTest} for X.509. The dns-01 challenges are answered by
 * {@link FakeDnsServer}.
 *
 * @author Lijun Liao (xipki)
 */
public class C509AcmeClientTest {

  private static final String HOST = "acme.example.org";

  private static final String BASE_URL = "https://" + HOST + "/cacme/";

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/shared/" +
      "xipki-mgmt-cli/xipki/sql/h2/acme-init.h2.sql";

  private static final long TIMEOUT_MS = 20_000;

  private static GatewayTestEnv env;

  private static FakeDnsServer dns;

  private static DataSourceWrapper acmeDatasource;

  private static C509AcmeResponder responder;

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv();
    dns = new FakeDnsServer();

    Path workDir = Files.createTempDirectory("xipki-c509-acme-client-test");
    String dbProps = "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:c509acme_" + UUID.randomUUID().toString().replace("-", "")
        + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n";
    Path dbConf = workDir.resolve("acme-db.properties");
    Files.writeString(dbConf, dbProps);

    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader(dbProps));
    acmeDatasource = new DataSourceFactory().createDataSource("c509-acme-client-test", props);
    ScriptRunner.runScript(acmeDatasource, Paths.get(SQL_SCRIPT).toString(),
        workDir.resolve("acme-init.log"), workDir.resolve("acme-init.error.log"));

    // as "sql --cert-format C509" does.
    Connection conn = acmeDatasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(
        "INSERT INTO DBSCHEMA (NAME,VALUE2) VALUES ('CERTFORMAT','C509')")) {
      ps.executeUpdate();
    } finally {
      acmeDatasource.returnConnection(conn);
    }

    String keyType = C509AcmeCertUtil.parseCsr(
        csr(KeyUtil.generateC509KeyPair2(KeySpec.P256), "x.example.org")).keyType();
    String conf = "{\n"
        + "  \"baseUrl\": \"" + BASE_URL + "\",\n"
        + "  \"dbConf\": \"" + dbConf.toAbsolutePath().toString().replace("\\", "/") + "\",\n"
        + "  \"syncDbSeconds\": 1,\n"
        + "  \"challengeTypes\": [\"dns-01\"],\n"
        + "  \"dnsResolvers\": [\"" + dns.address() + "\"],\n"
        + "  \"caProfiles\": [{\"keyTypes\": [\"" + keyType + "\"],"
        + " \"ca\": \"" + GatewayTestEnv.CA + "\", \"tlsProfile\": \"" + GatewayTestEnv.PROFILE
        + "\"}]\n"
        + "}\n";
    AcmeConf.Acme acmeConf = AcmeConf.Acme.parse(JsonParser.parseMap(conf, false));
    responder = new C509AcmeResponder(env.sdk(),
        GatewayUtil.c509CsrVerifier(env.ca().securities().securityFactory(), env.popControl()),
        acmeConf, workDir.toString());
    responder.start();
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
  private static class DirectTransport implements AcmeTransport {

    @Override
    public AcmeTransport.Response send(String method, String url, String contentType,
                                       String accept, byte[] body) {
      TestHttpRequest req = new TestHttpRequest(method).header("Host", HOST);
      if (contentType != null) {
        req.header("Content-Type", contentType);
      }
      req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, "/" + url.substring(BASE_URL.length()));

      HttpResponse resp = responder.service(req, body, new AuditEvent("test"));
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

  /** Replaces the next nonce returned by the server with an invalid one. */
  private static final class BadNonceTransport extends DirectTransport {

    private boolean corruptNext;

    @Override
    public AcmeTransport.Response send(String method, String url, String contentType,
                                       String accept, byte[] body) {
      AcmeTransport.Response resp = super.send(method, url, contentType, accept, body);
      if (corruptNext && resp.header("Replay-Nonce") != null) {
        corruptNext = false;
        Map<String, String> headers = new HashMap<>();
        headers.put("Replay-Nonce", "AAAAAAAAAAAAAAAAAAAAAA");
        headers.put("Location", resp.header("Location"));
        return new AcmeTransport.Response(resp.status(), resp.contentType(), headers,
            resp.body());
      }
      return resp;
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

  private static KeyPair ecKeyPair() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    return kpGen.generateKeyPair();
  }

  private static C509AcmeClient newClient(KeyPair keyPair) throws Exception {
    return newClient(keyPair, new DirectTransport());
  }

  private static C509AcmeClient newClient(KeyPair keyPair, AcmeTransport transport)
      throws Exception {
    C509AcmeClient client = new C509AcmeClient(BASE_URL + "directory", transport,
        keyPair.getPrivate(), CoseKey.ofPublicKey(keyPair.getPublic()), null);
    client.setPollIntervalMs(100);
    return client;
  }

  private static C509AcmeClient newAccountClient() throws Exception {
    C509AcmeClient client = newClient(ecKeyPair());
    client.newAccount(List.of("mailto:admin@example.org"), false);
    return client;
  }

  private static byte[] csr(KeyPairWithSubjectPublicKeyInfo kp, String domain) throws Exception {
    return C509CertificationRequestBuilder.of(new C509Name("CN=" + domain),
            kp.subjectPublicKeyInfo().c509())
        .extension(C509Extension.nonCritical(ConstExtensionId.subjectAltName,
            C509AltName.of(C509GeneralName.dns(domain))))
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

  /** A request signed with the account key (kid) is accepted: creates an order. */
  private static void assertAccountUsable(C509AcmeClient client) throws Exception {
    List<C509Identifier> ids = new ArrayList<>(1);
    ids.add(new C509Identifier("dns", domain("usable")));
    C509AcmeClient.OrderAndUrl order = client.newOrder(ids, null, null);
    Assert.assertEquals(C509Acme.STATUS_PENDING, (int) order.order().status());
  }

  private static List<byte[]> enroll(C509AcmeClient client, KeyPairWithSubjectPublicKeyInfo kp,
                                     String domain) throws Exception {
    return client.enrollCert(List.of(domain), csr(kp, domain), "dns-01", new DnsHandler(),
        TIMEOUT_MS);
  }

  @Test
  public void newAccountAndExisting() throws Exception {
    KeyPair kp = ecKeyPair();
    C509AcmeClient client = newClient(kp);
    String accountUrl = client.newAccount(List.of("mailto:admin@example.org"), false);
    Assert.assertNotNull(accountUrl);
    assertAccountUsable(client);

    C509AcmeClient existing = newClient(kp);
    Assert.assertEquals(accountUrl, existing.newAccount(null, true));

    try {
      newClient(ecKeyPair()).newAccount(null, true);
      Assert.fail("onlyReturnExisting with an unknown key must fail");
    } catch (AcmeClientException ex) {
      assertError("accountDoesNotExist", ex);
    }
  }

  @Test
  public void rsaAccountKey() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("RSA");
    kpGen.initialize(2048);
    C509AcmeClient client = newClient(kpGen.generateKeyPair());
    Assert.assertNotNull(client.newAccount(null, false));
    assertAccountUsable(client);
  }

  @Test
  public void enrollAndRevokeWithAccountKey() throws Exception {
    C509AcmeClient client = newAccountClient();
    String domain = domain("enroll");
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);

    List<byte[]> chain = enroll(client, kp, domain);
    Assert.assertEquals("chain length", 2, chain.size());
    C509Certificate cert = C509Certificate.parse(chain.get(0));
    C509Certificate caCert = C509Certificate.parse(chain.get(1));
    Assert.assertArrayEquals(env.ca().c509CaCert().getEncoded(), caCert.getEncoded());
    Assert.assertArrayEquals(caCert.subject().getEncoded(), cert.issuer().getEncoded());
    Assert.assertArrayEquals(kp.subjectPublicKeyInfo().c509().getEncoded(),
        cert.subjectPublicKey().getEncoded());

    client.revokeCert(chain.get(0), 1);
    try {
      client.revokeCert(chain.get(0), 1);
      Assert.fail("second revocation must fail");
    } catch (AcmeClientException ex) {
      assertError("alreadyRevoked", ex);
    }
  }

  @Test
  public void revokeWithCertKey() throws Exception {
    C509AcmeClient client = newAccountClient();
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    List<byte[]> chain = enroll(client, kp, domain("certkey"));

    // a client without account, signed with the key of the certificate
    C509AcmeClient certKeyClient = newClient(kp.keypair());
    certKeyClient.revokeCert(chain.get(0), null, kp.keypair().getPrivate(),
        kp.keypair().getPublic());

    try {
      client.revokeCert(chain.get(0), null);
      Assert.fail("second revocation must fail");
    } catch (AcmeClientException ex) {
      assertError("alreadyRevoked", ex);
    }
  }

  @Test
  public void badNonceIsRetried() throws Exception {
    BadNonceTransport transport = new BadNonceTransport();
    C509AcmeClient client = newClient(ecKeyPair(), transport);
    client.newAccount(null, false);

    transport.corruptNext = true;
    assertAccountUsable(client); // the client keeps the corrupted nonce
    Assert.assertFalse(transport.corruptNext);
    // the next request fails with badNonce, and is retried with the new nonce
    assertAccountUsable(client);
  }

  @Test
  public void keyChange() throws Exception {
    KeyPair oldKp = ecKeyPair();
    KeyPair newKp = ecKeyPair();

    C509AcmeClient client = newClient(oldKp);
    String accountUrl = client.newAccount(null, false);

    // the new key is used by another account
    C509AcmeClient usedKeyClient = newAccountClient();
    try {
      usedKeyClient.changeKey(oldKp.getPrivate(), oldKp.getPublic());
      Assert.fail("key of another account must be rejected");
    } catch (AcmeClientException ex) {
      Assert.assertEquals(409, ex.httpStatus());
    }

    client.changeKey(newKp.getPrivate(), newKp.getPublic());
    // the client signs with the new key now
    assertAccountUsable(client);

    // right after the key change (before the database is synchronized, finding CACME-2):
    // the new key finds the account, the old key does not.
    Assert.assertEquals(accountUrl, newClient(newKp).newAccount(null, true));
    try {
      newClient(oldKp).newAccount(null, true);
      Assert.fail("old key must not find the account");
    } catch (AcmeClientException ex) {
      assertError("accountDoesNotExist", ex);
    }
  }

  @Test
  public void deactivate() throws Exception {
    C509AcmeClient client = newAccountClient();
    client.deactivate();
    try {
      client.getAccount();
      Assert.fail("deactivated account must be rejected");
    } catch (AcmeClientException ex) {
      assertError("unauthorized", ex);
    }
  }

  /** POST-as-GET of the account. */
  @Test
  public void getAccount() throws Exception {
    C509AcmeClient client = newAccountClient();
    C509AccountResponse account = client.getAccount();
    Assert.assertEquals(C509Acme.STATUS_VALID, (int) account.status());
    Assert.assertEquals(List.of("mailto:admin@example.org"), account.contact());
  }

  @Test
  public void keyAuthorization() throws Exception {
    C509AcmeClient client = newClient(ecKeyPair());
    String thumbprint = client.thumbprint();
    Assert.assertEquals(43, thumbprint.length()); // base64url of SHA-256 without padding
    Assert.assertEquals("AQID." + thumbprint, client.keyAuthorization(new byte[]{1, 2, 3}));
  }

}
