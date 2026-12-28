// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.acme.client.AcmeClientException;
import org.xipki.acme.client.AcmeTransport;
import org.xipki.acme.client.CertChainWithProperties;
import org.xipki.acme.client.ChallengeHandler;
import org.xipki.acme.client.X509AcmeClient;
import org.xipki.pkix.mtc.CertificatePropertyList;
import org.xipki.asn1.mtc.MTCCertificationAuthority;
import org.xipki.pkix.mtc.MtcProof;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.pkix.mtc.TrustAnchorIdPattern;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.x509.X509AcmeResponder;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.mtc.MtcLog;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.json.JsonParser;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.acme.x509.X509OrderResponse;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.misc.NameId;

import java.io.StringReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * ACME enrollment of Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs, section 9):
 * standalone certificate with properties, alternate landmark-relative certificate (202, then
 * 200).
 *
 * @author Lijun Liao (xipki)
 */
public class X509AcmeMtcTest {

  private static final String HOST = "acme.example.org";

  private static final String BASE_URL = "https://" + HOST + "/acme/";

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/shared/" +
      "xipki-mgmt-cli/xipki/sql/h2/acme-init.h2.sql";

  private static final String MTC_CA = "mtc-acme";

  private static final String CA_ID = "32473.21";

  private static final long TIMEOUT_MS = 20_000;

  private static GatewayTestEnv env;

  private static FakeDnsServer dns;

  private static DataSourceWrapper acmeDatasource;

  private static X509AcmeResponder responder;

  private static AcmeConf.Acme acmeConf;

  private static Path workDir;

  /** The last Accept header sent by the client. */
  private static volatile String lastAccept;

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv("mtc");
    dns = new FakeDnsServer();

    CaManagerImpl caManager = env.ca().caManager();
    CaEntry entry = CaH2TestEnv.newCaEntry(MTC_CA);
    entry.base().setMtcControl(new MtcControl("caid=" + CA_ID
        + ",batch.interval=50ms,max.cert.lifetime=1d,landmark.interval=1h"));
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=" + CA_ID, null, "1", null, null);
    caManager.addCertprofileToCa(GatewayTestEnv.PROFILE, MTC_CA);
    caManager.addRequestorToCa(new CaHasRequestorEntry(new NameId(null, "gateway"),
        new Permissions(PermissionConstants.ALL), List.of("all")), MTC_CA);

    workDir = Files.createTempDirectory("xipki-acme-mtc-test");
    String dbProps = "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:acmemtc_" + UUID.randomUUID().toString().replace("-", "")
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
    acmeDatasource = new DataSourceFactory().createDataSource("acme-mtc-test", props);
    ScriptRunner.runScript(acmeDatasource, Paths.get(SQL_SCRIPT).toString(),
        workDir.resolve("acme-init.log"), workDir.resolve("acme-init.error.log"));

    String conf = "{\n"
        + "  \"baseUrl\": \"" + BASE_URL + "\",\n"
        + "  \"dbConf\": \"" + dbConf.toAbsolutePath().toString().replace("\\", "/") + "\",\n"
        + "  \"syncDbSeconds\": 1,\n"
        + "  \"challengeTypes\": [\"dns-01\"],\n"
        + "  \"dnsResolvers\": [\"" + dns.address() + "\"],\n"
        + "  \"caProfiles\": [{\"keyTypes\": [\"1.2.840.10045.2.1\"],"
        + " \"ca\": \"" + MTC_CA + "\", \"tlsProfile\": \"" + GatewayTestEnv.PROFILE + "\"}]\n"
        + "}\n";
    acmeConf = AcmeConf.Acme.parse(JsonParser.parseMap(conf, false));
    startResponder();
  }

  private static void startResponder() throws Exception {
    responder = new X509AcmeResponder(env.sdk(),
        GatewayUtil.csrVerifier(env.ca().securities().securityFactory(), env.popControl()),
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

  @Test
  public void standaloneAndLandmarkRelative() throws Exception {
    java.security.KeyPair accountKey = ecKeyPair();
    X509AcmeClient client = new X509AcmeClient(BASE_URL + "directory", new DirectTransport(),
        accountKey.getPrivate(), accountKey.getPublic());
    client.setPollIntervalMs(100);
    client.newAccount(List.of("mailto:admin@example.org"), false);

    String domain = "mtc-" + UUID.randomUUID().toString().substring(0, 8) + ".example.org";
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateX509KeyPair2(KeySpec.P256);
    X509OrderResponse order = client.enrollOrder(List.of(domain), csr(kp, domain), "dns-01",
        new DnsHandler(), TIMEOUT_MS);

    // default media type: only the end-entity certificate, the trust anchor is omitted
    List<byte[]> chain = client.downloadChain(order.certificate());
    Assert.assertEquals(1, chain.size());

    // with properties
    CertChainWithProperties standalone = client.downloadChainWithProperties(order.certificate());
    Assert.assertEquals("application/pem-certificate-chain-with-properties, "
        + "application/pem-certificate-chain", lastAccept);
    Assert.assertEquals(1, standalone.certs().size());
    Assert.assertArrayEquals(chain.get(0), standalone.certs().get(0));
    Assert.assertNotNull("acme-optional-alternate", standalone.alternateUrl());
    Assert.assertTrue(standalone.alternateUrl(), standalone.alternateUrl().startsWith(
        BASE_URL + "cert-alt/"));

    TrustAnchorId caId = TrustAnchorId.ofText(CA_ID);
    CertificatePropertyList props = CertificatePropertyList.decode(standalone.properties());
    Assert.assertEquals(caId, props.trustAnchorId());
    Assert.assertEquals(List.of(TrustAnchorIdPattern.ofText(CA_ID + ".2.{0-}.{0-}")),
        props.trustAnchorGroups());

    X509Certificate cert = X509Certificate.fromEncoded(standalone.certs().get(0));
    X509Cert caCert = env.ca().caManager().getCaCerts(MTC_CA).get(0).x509();
    MTCCertificationAuthority mtcCa = caCert.getCert().getExtension(
        ExtensionOIDs.id_pe_mtcCertificationAuthority_SHA256).getMtcCertificationAuthority();
    MtcVerifier.Info info = new MtcVerifier(caId, mtcCa.minSerial(), mtcCa.maxSerial())
        .addCosigner(caId, new MtcVerifier.Cosigner(caCert.publicKey(), mtcCa.getSigAlg()))
        .verify(cert);

    // no landmark yet: HTTP 202, with timeout 0 no retry
    Assert.assertNull(client.downloadAlternate(standalone.alternateUrl(), 0));

    // allocate a landmark
    MtcLog log = env.ca().caManager().getCaInstance(MTC_CA).mtcLog();
    Assert.assertTrue(log.allocateLandmark());

    CertChainWithProperties alt = client.downloadAlternate(standalone.alternateUrl(), 0);
    Assert.assertNotNull(alt);
    Assert.assertNull("no alternate of the alternate", alt.alternateUrl());
    CertificatePropertyList altProps = CertificatePropertyList.decode(alt.properties());
    Assert.assertEquals(caId.landmarkId(1, 1), altProps.trustAnchorId());
    Assert.assertEquals(List.of(TrustAnchorIdPattern.ofText(CA_ID + ".2.1.{1-}")),
        altProps.trustAnchorGroups());

    X509Certificate lmCert = X509Certificate.fromEncoded(alt.certs().get(0));
    Assert.assertArrayEquals(cert.getTBSCertificate().getEncoded(),
        lmCert.getTBSCertificate().getEncoded());
    MtcProof proof = MtcProof.decode(lmCert.getSignature().getOctets());
    Assert.assertTrue(proof.signatures().isEmpty());

    // relying party with the landmark subtree only
    MtcLog.LandmarkProof lp = log.getLandmarkProof(1, info.index());
    byte[] subtreeHash = org.xipki.pkix.mtc.MerkleTree.evaluateInclusionProof(
        lp.subtree().start(), lp.subtree().end(), info.index(), info.entryHash(),
        lp.inclusionProof());
    new MtcVerifier(caId, BigInteger.ONE.shiftLeft(48), MtcControl.MAX_SERIAL)
        .addTrustedSubtree(1, lp.subtree().start(), lp.subtree().end(), subtreeHash)
        .verify(lmCert);
  }

  /** After a restart, the certificates are read from the database. */
  @Test
  public void downloadAfterRestart() throws Exception {
    java.security.KeyPair accountKey = ecKeyPair();
    X509AcmeClient client = new X509AcmeClient(BASE_URL + "directory", new DirectTransport(),
        accountKey.getPrivate(), accountKey.getPublic());
    client.setPollIntervalMs(100);
    client.newAccount(List.of("mailto:admin@example.org"), false);
    String domain = "mtc-" + UUID.randomUUID().toString().substring(0, 8) + ".example.org";
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateX509KeyPair2(KeySpec.P256);
    String certUrl = client.enrollOrder(List.of(domain), csr(kp, domain), "dns-01",
        new DnsHandler(), TIMEOUT_MS).certificate();
    byte[] cert = client.downloadChain(certUrl).get(0);
    Assert.assertTrue(
        env.ca().caManager().getCaInstance(MTC_CA).mtcLog().allocateLandmark());

    responder.close();
    startResponder();

    CertChainWithProperties standalone = client.downloadChainWithProperties(certUrl);
    Assert.assertArrayEquals(cert, standalone.certs().get(0));
    CertChainWithProperties alt = client.downloadAlternate(standalone.alternateUrl(), 0);
    Assert.assertArrayEquals(
        X509Certificate.fromEncoded(cert).getTBSCertificate().getEncoded(),
        X509Certificate.fromEncoded(alt.certs().get(0)).getTBSCertificate().getEncoded());
  }

  /** The revocation request may contain the standalone or the landmark-relative certificate. */
  @Test
  public void revokeWithEachCertificate() throws Exception {
    for (boolean landmark : new boolean[] {false, true}) {
      java.security.KeyPair accountKey = ecKeyPair();
      X509AcmeClient client = new X509AcmeClient(BASE_URL + "directory", new DirectTransport(),
          accountKey.getPrivate(), accountKey.getPublic());
      client.setPollIntervalMs(100);
      client.newAccount(List.of("mailto:admin@example.org"), false);

      String domain = "mtc-" + UUID.randomUUID().toString().substring(0, 8) + ".example.org";
      KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateX509KeyPair2(KeySpec.P256);
      X509OrderResponse order = client.enrollOrder(List.of(domain), csr(kp, domain), "dns-01",
          new DnsHandler(), TIMEOUT_MS);
      CertChainWithProperties standalone =
          client.downloadChainWithProperties(order.certificate());
      Assert.assertTrue(
          env.ca().caManager().getCaInstance(MTC_CA).mtcLog().allocateLandmark());
      byte[] cert = standalone.certs().get(0);
      byte[] lmCert = client.downloadAlternate(standalone.alternateUrl(), 0).certs().get(0);

      // the same MTCProof with another TBSCertificate
      X509Certificate c = X509Certificate.fromEncoded(cert);
      X509TBSCertificate t = c.getTBSCertificate();
      byte[] other = new X509Certificate(new X509TBSCertificate(2, t.getSerialNumber(),
          t.getSignature(), t.getIssuer(), t.getValidity(), new X500Name("CN=other.example.org"),
          t.getSubjectPublicKeyInfo(), t.getExtensions()), c.getSignatureAlgorithm(),
          c.getSignature()).getEncoded();
      AcmeClientException ex = Assert.assertThrows(AcmeClientException.class,
          () -> client.revokeCert(other, 1));
      Assert.assertEquals("unauthorized", ex.errorType());

      if (landmark) {
        // with the key of the certificate
        client.revokeCert(lmCert, 1, kp.keypair().getPrivate(), kp.keypair().getPublic());
      } else {
        client.revokeCert(cert, 1);
      }
      Assert.assertTrue(env.ca().caManager().getCert(MTC_CA,
          t.getSerialNumber().getValue()).isRevoked());

      // the revocation applies to both
      for (byte[] b : new byte[][] {cert, lmCert}) {
        ex = Assert.assertThrows(AcmeClientException.class, () -> client.revokeCert(b, 1));
        Assert.assertEquals("alreadyRevoked", ex.errorType());
      }
    }
  }

  @Test
  public void linkParsing() throws Exception {
    // the directory link added by the server must not hide the alternate link
    java.lang.reflect.Method m = Class.forName(
        "org.xipki.acme.client.AcmeAlternates").getDeclaredMethod(
        "linkUrl", String.class, String.class);
    m.setAccessible(true);
    String link = "<https://a/cert-alt/1>;rel=\"acme-optional-alternate\", "
        + "<https://a/directory>;rel=\"index\"";
    Assert.assertEquals("https://a/cert-alt/1", m.invoke(null, link, "acme-optional-alternate"));
    Assert.assertEquals("https://a/directory", m.invoke(null, link, "index"));
    Assert.assertNull(m.invoke(null, link, "up"));
  }

  private static java.security.KeyPair ecKeyPair() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    return kpGen.generateKeyPair();
  }

  private static byte[] csr(KeyPairWithSubjectPublicKeyInfo kp, String domain) throws Exception {
    Extension san = Extension.ofSubjectAlternativeName(false,
        new GeneralNames(GeneralName.ofDnsName(domain)));
    return new X509CertificationRequest.CsrBuilder(
        new X500Name("CN=" + domain + ",O=myorg,C=DE"), kp.subjectPublicKeyInfo().x509())
        .setAttribute(Attribute.ofExtensionRequest(new Extensions(san)))
        .build(KeyUtil.getSigner(kp.keypair().getPrivate(), kp.keypair().getPublic())
            .contentSigner())
        .getEncoded();
  }

  /** Calls the responder directly, with the Accept header and combined repeated headers. */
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
        lastAccept = accept;
      }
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
      dns.setTxt("_acme-challenge." + identifier, dns01Value);
    }

    @Override
    public void cleanup(String type, String identifier, String token) {
    }

  }

}
