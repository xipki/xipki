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
import org.xipki.acme.client.CertChainWithProperties;
import org.xipki.acme.client.ChallengeHandler;
import org.xipki.pkix.mtc.CertificatePropertyList;
import org.xipki.pkix.mtc.MtcProof;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.pkix.mtc.TrustAnchorIdPattern;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.csr.C509CertificationRequestBuilder;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.c509.C509AcmeCertUtil;
import org.xipki.ca.gateway.acme.c509.C509AcmeResponder;
import org.xipki.ca.gateway.test.FakeDnsServer;
import org.xipki.ca.gateway.test.TestHttpRequest;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.mtc.MtcLog;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.json.JsonParser;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.acme.c509.C509Acme;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.MtcCaCert;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.misc.NameId;

import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * CBOR ACME enrollment of C509 Merkle Tree Certificates (draft-liao-acme-c509, section "Merkle
 * Tree Certificates"): standalone certificate with properties, alternate landmark-relative
 * certificate (202, then 200), revocation with each of them.
 *
 * @author Lijun Liao (xipki)
 */
public class C509AcmeMtcTest {

  private static final String HOST = "acme.example.org";

  private static final String BASE_URL = "https://" + HOST + "/cacme/";

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/shared/" +
      "xipki-mgmt-cli/xipki/sql/h2/acme-init.h2.sql";

  private static final String MTC_CA = "mtc-acme";

  private static final String CA_ID = "32473.21";

  private static final long TIMEOUT_MS = 20_000;

  private static GatewayTestEnv env;

  private static FakeDnsServer dns;

  private static DataSourceWrapper acmeDatasource;

  private static C509AcmeResponder responder;

  private static AcmeConf.Acme acmeConf;

  private static Path workDir;

  /** The last Accept header sent by the client. */
  private static volatile String lastAccept;

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv("mtc");
    dns = new FakeDnsServer();

    CaManagerImpl caManager = env.ca().caManager();
    CaEntry entry = CaH2TestEnv.newCaEntry(MTC_CA, CertFormat.C509);
    entry.base().setMtcControl(new MtcControl("caid=" + CA_ID
        + ",batch.interval=50ms,max.cert.lifetime=1d,landmark.interval=1h"));
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=" + CA_ID, null, "1", null, null);
    caManager.addCertprofileToCa(GatewayTestEnv.PROFILE, MTC_CA);
    caManager.addRequestorToCa(new CaHasRequestorEntry(new NameId(null, "gateway"),
        new Permissions(PermissionConstants.ALL), List.of("all")), MTC_CA);

    workDir = Files.createTempDirectory("xipki-c509-acme-mtc-test");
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
    acmeDatasource = new DataSourceFactory().createDataSource("c509-acme-mtc-test", props);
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
        + " \"ca\": \"" + MTC_CA + "\", \"tlsProfile\": \"" + GatewayTestEnv.PROFILE
        + "\"}]\n"
        + "}\n";
    acmeConf = AcmeConf.Acme.parse(JsonParser.parseMap(conf, false));
    startResponder();
  }

  private static void startResponder() throws Exception {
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
  private static final class DirectTransport implements AcmeTransport {

    @Override
    public AcmeTransport.Response send(String method, String url, String contentType,
                                       String accept, byte[] body) {
      TestHttpRequest req = new TestHttpRequest(method).header("Host", HOST);
      if (contentType != null) {
        req.header("Content-Type", contentType);
      }
      if (accept != null) {
        req.header("Accept", accept);
      }
      lastAccept = accept;
      req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, "/" + url.substring(BASE_URL.length()));

      HttpResponse resp = responder.service(req, body, new AuditEvent("test"));
      Map<String, String> headers = new HashMap<>();
      if (resp.headers() != null) {
        for (Map.Entry<String, List<String>> e : resp.headers().entrySet()) {
          if (e.getValue() != null && !e.getValue().isEmpty()) {
            headers.put(e.getKey(), String.join(", ", e.getValue()));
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

  private static KeyPair ecKeyPair() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    return kpGen.generateKeyPair();
  }

  private static C509AcmeClient newClient(KeyPair keyPair) throws Exception {
    C509AcmeClient client = new C509AcmeClient(BASE_URL + "directory", new DirectTransport(),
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

  private static C509Cert parse(byte[] encoded) throws Exception {
    return new C509Cert(C509Certificate.parse(encoded), encoded);
  }

  private static MtcLog log() throws Exception {
    return env.ca().caManager().getCaInstance(MTC_CA).mtcLog();
  }

  private static String enrollOrder(C509AcmeClient client, KeyPairWithSubjectPublicKeyInfo kp)
      throws Exception {
    String domain = "mtc-" + UUID.randomUUID().toString().substring(0, 8) + ".example.org";
    return client.enrollOrder(List.of(domain), csr(kp, domain), "dns-01", new DnsHandler(),
        TIMEOUT_MS).certificate();
  }

  /** After a restart, the certificates are read from the database. */
  @Test
  public void downloadAfterRestart() throws Exception {
    C509AcmeClient client = newAccountClient();
    String certUrl = enrollOrder(client, KeyUtil.generateC509KeyPair2(KeySpec.P256));
    byte[] cert = client.downloadChainWithProperties(certUrl).certs().get(0);
    Assert.assertTrue(log().allocateLandmark());

    responder.close();
    startResponder();

    CertChainWithProperties standalone = client.downloadChainWithProperties(certUrl);
    Assert.assertArrayEquals(cert, standalone.certs().get(0));
    CertChainWithProperties alt = client.downloadAlternate(standalone.alternateUrl(), 0);
    Assert.assertArrayEquals(parse(cert).getCert().body().getEncoded(),
        parse(alt.certs().get(0)).getCert().body().getEncoded());
  }

  @Test
  public void standaloneAndLandmarkRelative() throws Exception {
    C509AcmeClient client = newAccountClient();
    String certUrl = enrollOrder(client, KeyUtil.generateC509KeyPair2(KeySpec.P256));

    // default media type: only the end-entity certificate, the trust anchor is omitted
    AcmeTransport.Response plain = client.post(certUrl, null, true);
    Assert.assertEquals(C509Acme.CT_CERT_CHAIN, plain.contentType());
    Assert.assertTrue(plain.header("Link"),
        plain.header("Link").contains("rel=\"acme-optional-alternate\""));
    CoseC509 chain = CoseC509.parse(plain.body());
    Assert.assertEquals(1, chain.size());

    // with properties
    CertChainWithProperties standalone = client.downloadChainWithProperties(certUrl);
    Assert.assertEquals("application/cose-c509-chain-with-properties+cbor, "
        + "application/cose-c509+cbor;usage=chain", lastAccept);
    Assert.assertEquals(1, standalone.certs().size());
    Assert.assertArrayEquals(chain.encodedCertificates().get(0), standalone.certs().get(0));
    Assert.assertTrue(standalone.alternateUrl(),
        standalone.alternateUrl().startsWith(BASE_URL + "cert-alt/"));

    TrustAnchorId caId = TrustAnchorId.ofText(CA_ID);
    CertificatePropertyList props = CertificatePropertyList.decode(standalone.properties());
    Assert.assertEquals(caId, props.trustAnchorId());
    Assert.assertEquals(List.of(TrustAnchorIdPattern.ofText(CA_ID + ".2.{0-}.{0-}")),
        props.trustAnchorGroups());

    C509Cert cert = parse(standalone.certs().get(0));
    MtcVerifier.Info info = MtcCaCert.of(env.ca().caManager().getCaCerts(MTC_CA).get(0))
        .newVerifier().verify(cert);

    // no landmark covers the certificate yet: HTTP 202, with timeout 0 no retry
    AcmeTransport.Response accepted = client.post(standalone.alternateUrl(), null, true);
    Assert.assertEquals(202, accepted.status());
    Assert.assertTrue(Long.parseLong(accepted.header("Retry-After")) > 0);
    Assert.assertNull(client.downloadAlternate(standalone.alternateUrl(), 0));

    // allocate a landmark
    Assert.assertTrue(log().allocateLandmark());
    MtcLog.LandmarkProof lp = log().getLandmarkProof(1, info.index());

    CertChainWithProperties alt = client.downloadAlternate(standalone.alternateUrl(), 0);
    Assert.assertNotNull(alt);
    Assert.assertNull("no alternate of the alternate", alt.alternateUrl());
    CertificatePropertyList altProps = CertificatePropertyList.decode(alt.properties());
    Assert.assertEquals(caId.landmarkId(1, lp.landmarkNumber()), altProps.trustAnchorId());
    Assert.assertEquals(List.of(TrustAnchorIdPattern.ofText(
        CA_ID + ".2.1.{" + lp.landmarkNumber() + "-}")), altProps.trustAnchorGroups());

    C509Cert lmCert = parse(alt.certs().get(0));
    Assert.assertArrayEquals(cert.getCert().body().getEncoded(),
        lmCert.getCert().body().getEncoded());
    Assert.assertTrue(MtcProof.decode(MtcVerifier.proofBytes(lmCert.getCert()))
        .signatures().isEmpty());

    // without the properties
    AcmeTransport.Response plainAlt = client.post(standalone.alternateUrl(), null, true);
    Assert.assertEquals(C509Acme.CT_CERT_CHAIN, plainAlt.contentType());
    Assert.assertArrayEquals(alt.certs().get(0),
        CoseC509.parse(plainAlt.body()).encodedCertificates().get(0));

    // relying party with the landmark subtree only
    byte[] subtreeHash = MerkleTree.evaluateInclusionProof(lp.subtree().start(),
        lp.subtree().end(), info.index(), info.entryHash(), lp.inclusionProof());
    new MtcVerifier(caId, null, null)
        .addTrustedSubtree(1, lp.subtree().start(), lp.subtree().end(), subtreeHash)
        .verify(lmCert);
  }

  /** The revocation request may contain the standalone or the landmark-relative certificate. */
  @Test
  public void revokeWithEachCertificate() throws Exception {
    for (boolean landmark : new boolean[] {false, true}) {
      C509AcmeClient client = newAccountClient();
      KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
      CertChainWithProperties standalone =
          client.downloadChainWithProperties(enrollOrder(client, kp));
      Assert.assertTrue(log().allocateLandmark());
      byte[] lmCert = client.downloadAlternate(standalone.alternateUrl(), 0).certs().get(0);
      byte[] cert = standalone.certs().get(0);

      // a certificate with the same serial number, which does not match the log entry
      C509TBSCertificate t = C509Certificate.parse(cert).body();
      byte[] other = new C509Certificate(new C509TBSCertificate(t.type(), t.serialNumber(),
          t.signatureAlgorithm(), t.issuer(), new C509Name("CN=other.example.org"),
          t.notBefore(), t.notAfter(), t.subjectPublicKey(), t.extensions()),
          C509Certificate.parse(cert).signature()).getEncoded();
      AcmeClientException ex = Assert.assertThrows(AcmeClientException.class,
          () -> client.revokeCert(other, 1));
      Assert.assertEquals("unauthorized", ex.errorType());

      if (landmark) {
        // with the key of the certificate
        newClient(kp.keypair()).revokeCert(lmCert, 1, kp.keypair().getPrivate(),
            kp.keypair().getPublic());
      } else {
        client.revokeCert(cert, 1);
      }
      Assert.assertTrue(env.ca().caManager().getCert(MTC_CA, t.serialNumber()).isRevoked());

      // the revocation applies to both
      for (byte[] c : new byte[][] {cert, lmCert}) {
        ex = Assert.assertThrows(AcmeClientException.class, () -> client.revokeCert(c, 1));
        Assert.assertEquals("alreadyRevoked", ex.errorType());
      }
    }
  }

}
