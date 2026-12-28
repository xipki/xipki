// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test.c509;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509CertificateBuilder;
import org.xipki.c509.csr.C509CertificationRequestBuilder;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.name.C509Name;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.KemChallengeStore;
import org.xipki.ca.gateway.KemPopHandler;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.gateway.est.C509EstResponder;
import org.xipki.ca.gateway.rest.RestResponder;
import org.xipki.ca.gateway.test.TestHttpRequest;
import org.xipki.ca.sdk.ErrorResponse;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.ca.sdk.SdkResponse;
import org.xipki.ca.server.SdkResponder;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.crypto.ContentSigner;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.auth.SimpleRequestorAuthenticator;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.conf.KeystoreConf;
import org.xipki.util.misc.NameId;
import org.xipki.util.misc.PemEncoder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;

/**
 * The environment of the gateway tests: the CA of {@link CaH2TestEnv}, whose SDK interface
 * ({@link SdkResponder}) is served by the HTTP server of the JDK, and the EST and REST
 * responders, which access the CA via a real {@link SdkClient}.
 * <p>
 * The gateway is registered in the CA as requestor with its certificate, which is passed to
 * the CA as (X.509) TLS client certificate. The gateway authenticates its clients with
 * {@link SimpleRequestorAuthenticator}. EST: {@link #estClientCert()} may do everything,
 * {@link #estClientCertNoEnroll()} may not enroll certificates.
 * REST: user {@link #USER} may do everything, user
 * {@link #USER_NO_ENROLL} may not enroll certificates.
 *
 * @author Lijun Liao (xipki)
 */
public final class GatewayTestEnv implements AutoCloseable {

  public static final String CA = CaH2TestEnv.CA_NAME;

  public static final String PROFILE = CaH2TestEnv.PROFILE_TLS;

  public static final String USER = "user1";

  public static final String PASSWORD = "password1";

  public static final String USER_NO_ENROLL = "user2";

  public static final String PASSWORD_NO_ENROLL = "password2";

  /** Profile (and gateway CA profile) for keys that cannot sign: X25519 and ML-KEM-768. */
  public static final String PROFILE_KEX = "kex";

  private final CaH2TestEnv ca;

  private final HttpServer raServer;

  private final RestResponder restResponder;

  private final C509EstResponder estResponder;

  /** Maximal number of outstanding KEM challenges per EST client. */
  public static final int MAX_KEM_CHALLENGES = 3;

  private final TestClock clock = new TestClock();

  /** The KEM challenges of EST. */
  private final KemChallengeStore kemChallenges;

  /** The KEM challenges of REST, separate from those of EST. */
  private final KemChallengeStore restKemChallenges;

  private final SdkClient sdk;

  private final PopControl popControl;

  /** TLS client certificates for EST: may do everything, may not enroll, and unknown. */
  private final X509Certificate estClientCert;

  private final X509Certificate estClientCertNoEnroll;

  private final X509Certificate unknownClientCert;

  /** The certificate of the static DH key (X25519) of the gateway for DH-based POP. */
  private C509Cert dhPopCert;

  public GatewayTestEnv() throws Exception {
    this(new String[0]);
  }

  /**
   * Creates the environment.
   *
   * @param extraDatabases see {@link CaH2TestEnv#CaH2TestEnv(String...)}.
   */
  public GatewayTestEnv(String... extraDatabases) throws Exception {
    ca = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(CertFormat.C509)
        .extraDatabases(extraDatabases));
    CaManagerImpl caManager = ca.caManager();

    // the gateway as requestor of the CA
    X509Cert gatewayCert = newCert();
    NameId gatewayIdent = new NameId(null, "gateway");
    String gatewayPem = new String(PemEncoder.encode(gatewayCert.getEncoded(),
        PemEncoder.PemLabel.CERTIFICATE), StandardCharsets.US_ASCII);
    caManager.addRequestor(new RequestorEntry(gatewayIdent, RequestorEntry.TYPE_CERT, gatewayPem));
    caManager.addRequestorToCa(new CaHasRequestorEntry(gatewayIdent,
        new Permissions(PermissionConstants.ALL), List.of("all")), CA);

    X509Certificate jceGatewayCert = toJceCert(gatewayCert);
    SdkResponder sdkResponder = new SdkResponder(null, caManager);
    raServer = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    raServer.createContext("/ra", exchange -> serveRa(exchange, sdkResponder, jceGatewayCert));
    raServer.start();

    sdk = new SdkClient(
        "http://127.0.0.1:" + raServer.getAddress().getPort() + "/ra/", null, null);

    SimpleRequestorAuthenticator authenticator = new SimpleRequestorAuthenticator();
    X509Cert estCert = newCert();
    X509Cert estCertNoEnroll = newCert();
    estClientCert = toJceCert(estCert);
    estClientCertNoEnroll = toJceCert(estCertNoEnroll);
    unknownClientCert = toJceCert(newCert());
    authenticator.init(writeRequestorsConf(estCert, estCertNoEnroll).toString(), null);

    // POP of X25519 keys with the static DH key; the POP of KEM keys uses kemc
    popControl = new PopControl(new GatewayConf.PopControlConf(null,
        new KeystoreConf("PKCS12", "CHANGEIT", FileOrBinary.ofBinary(newDhPopKeystore()))),
        null);

    // profile for X25519 and ML-KEM keys
    caManager.addCertprofile(new CertprofileEntry(new NameId(null, PROFILE_KEX), "xijson",
        kexProfile()));
    caManager.addCertprofileToCa(PROFILE_KEX, CA);

    GatewayConf.CaProfilesControl caProfiles = new GatewayConf.CaProfilesControl(List.of(
        new GatewayConf.CaProfileConf("default", CA, PROFILE),
        new GatewayConf.CaProfileConf("tls", CA, PROFILE),
        new GatewayConf.CaProfileConf(PROFILE_KEX, CA, PROFILE_KEX)));

    restKemChallenges = new KemChallengeStore(Duration.ofMinutes(5), Duration.ofMinutes(1),
        MAX_KEM_CHALLENGES, clock, false);
    restResponder = new RestResponder(CertFormat.C509, sdk,
        ca.securities().securityFactory(), authenticator,
        popControl, caProfiles, null, new KemPopHandler(restKemChallenges));
    kemChallenges = new KemChallengeStore(Duration.ofMinutes(5), Duration.ofMinutes(1),
        MAX_KEM_CHALLENGES, clock, false);
    estResponder = new C509EstResponder(sdk, ca.securities().securityFactory(), authenticator,
        popControl, caProfiles, null, new KemPopHandler(kemChallenges));
  }

  /** The clock of the KEM challenges. */
  public TestClock clock() {
    return clock;
  }

  public KemChallengeStore kemChallenges() {
    return kemChallenges;
  }

  public KemChallengeStore restKemChallenges() {
    return restKemChallenges;
  }

  public CaH2TestEnv ca() {
    return ca;
  }

  public RestResponder restResponder() {
    return restResponder;
  }

  public C509EstResponder estResponder() {
    return estResponder;
  }

  /** The TLS client certificate which may do everything via EST. */
  public X509Certificate estClientCert() {
    return estClientCert;
  }

  /** The TLS client certificate which may not enroll certificates via EST. */
  public X509Certificate estClientCertNoEnroll() {
    return estClientCertNoEnroll;
  }

  /** A TLS client certificate which is not known to the gateway. */
  public X509Certificate unknownClientCert() {
    return unknownClientCert;
  }

  /** The SDK client of the gateway to the CA. */
  public SdkClient sdk() {
    return sdk;
  }

  public PopControl popControl() {
    return popControl;
  }

  /** The certificate of the static DH key of the gateway (for the DH-based POP). */
  public C509Cert dhPopCert() {
    return dhPopCert;
  }

  /** PKCS#12 keystore with a static X25519 key and its certificate (issued by an Ed25519 key). */
  private byte[] newDhPopKeystore() throws Exception {
    KeyPair dhKp = KeyUtil.generateKeyPair(KeySpec.X25519);
    dhPopCert = newDhCert("CN=DH POP X25519", dhKp.getPublic());
    Pkcs12KeyStore ks = new Pkcs12KeyStore();
    ks.setC509KeyEntry("dh-pop", PrivateKeyInfo.fromPrivateKey(dhKp.getPrivate()),
        dhPopCert.getCert());
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    ks.store(out, "CHANGEIT".toCharArray());
    return out.toByteArray();
  }

  /** The certificate of a DH key, issued by a new Ed25519 key. */
  public static C509Cert newDhCert(String subject, PublicKey publicKey) throws Exception {
    KeyPair issuerKp = KeyUtil.generateKeyPair(KeySpec.ED25519);
    ContentSigner signer =
        KeyUtil.getSigner(issuerKp.getPrivate(), issuerKp.getPublic()).contentSigner();
    Instant now = Instant.now();
    C509Certificate issuer = C509CertificateBuilder.of(new C509Name("CN=DH POP issuer"),
            KeyUtil.createC509SubjectPublicKeyInfo(issuerKp.getPublic()))
        .serialNumber(BigInteger.ONE).validity(now, now.plus(1, ChronoUnit.DAYS))
        .build(signer);
    return new C509Cert(C509CertificateBuilder.of(new C509Name(subject),
            KeyUtil.createC509SubjectPublicKeyInfo(publicKey))
        .serialNumber(BigInteger.valueOf(0x1234)).validity(now, now.plus(1, ChronoUnit.DAYS))
        .issuedBy(issuer).build(signer));
  }

  /**
   * The TLS profile for X25519 (keyAgreement) and ML-KEM-768 (keyEncipherment) keys, with
   * KeyUsage per key type ({@code appliesTo}) as in the shipped QA profiles.
   */
  private static String kexProfile() throws IOException {
    String tls;
    try (InputStream in = GatewayTestEnv.class.getResourceAsStream(
        "/certprofile/certprofile-" + PROFILE + ".json")) {
      tls = new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
    String ret = tls.replaceFirst("(?s)\"keyAlgorithms\": \\[[^\\]]*\\]",
            "\"keyAlgorithms\": [\"X25519\", \"MLKEM768\"]")
        .replaceFirst("(?s)\\{\\s*\"required\": \\[\\s*\"dataEncipherment\",\\s*"
            + "\"digitalSignature\",\\s*\"keyAgreement\",\\s*\"keyEncipherment\"\\s*\\]\\s*\\}",
            "{\"appliesTo\": [\"X25519\"], \"required\": [\"keyAgreement\"]}, "
            + "{\"appliesTo\": [\"MLKEM768\"], \"required\": [\"keyEncipherment\"]}");
    if (ret.equals(tls) || ret.contains("\"digitalSignature\"")) {
      throw new IOException("could not derive the kex profile");
    }
    return ret;
  }

  @Override
  public void close() {
    raServer.stop(0);
    ca.close();
  }

  /** Returns the value of the HTTP header Authorization for basic authentication. */
  public static String basicAuth(String user, String password) {
    return "Basic " + Base64.getEncoder().encodeToString(
        (user + ":" + password).getBytes(StandardCharsets.UTF_8));
  }

  /** Returns an encoded C509 certification request with a new P-256 key. */
  public static byte[] newCsr(String subject, C509Extension... extensions) throws Exception {
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    C509CertificationRequestBuilder builder =
        C509CertificationRequestBuilder.of(new C509Name(subject), kp.subjectPublicKeyInfo().c509());
    for (C509Extension extension : extensions) {
      builder.extension(extension);
    }
    return builder.build(KeyUtil.getSigner(kp.keypair().getPrivate(), kp.keypair().getPublic())
            .contentSigner())
        .getEncoded();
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

  private static X509Certificate toJceCert(X509Cert cert) throws Exception {
    return (X509Certificate) CertificateFactory.getInstance("X.509")
        .generateCertificate(new ByteArrayInputStream(cert.getEncoded()));
  }

  private static String certConf(X509Cert cert, String permissions) {
    return "  {\"cert\": {\"binary\": \""
        + Base64.getEncoder().encodeToString(cert.getEncoded()) + "\"},\n"
        + "   \"protocols\": [\"EST\"], \"permissions\": [" + permissions + "],\n"
        + "   \"caProfiles\": [{\"ca\": \"ALL\", \"profiles\": [\"ALL\"]}]}";
  }

  private Path writeRequestorsConf(X509Cert estCert, X509Cert estCertNoEnroll)
      throws IOException {
    String conf = "{\"passwords\": [\n"
        + "  {\"user\": \"" + USER + "\", \"password\": \"" + PASSWORD + "\",\n"
        + "   \"protocols\": [\"ALL\"], \"permissions\": [\"ALL\"],\n"
        + "   \"caProfiles\": [{\"ca\": \"ALL\", \"profiles\": [\"ALL\"]}]},\n"
        + "  {\"user\": \"" + USER_NO_ENROLL + "\", \"password\": \"" + PASSWORD_NO_ENROLL
        + "\",\n"
        + "   \"protocols\": [\"ALL\"], \"permissions\": [\"REVOKE_CERT\", \"UNSUSPEND_CERT\"],\n"
        + "   \"caProfiles\": [{\"ca\": \"ALL\", \"profiles\": [\"ALL\"]}]}\n"
        + "], \"certs\": [\n" + certConf(estCert, "\"ALL\"") + ",\n"
        + certConf(estCertNoEnroll, "\"REVOKE_CERT\"") + "\n]}\n";
    Path file = Files.createTempFile("gateway-requestors", ".json");
    Files.writeString(file, conf);
    return file;
  }

  /** Serves the SDK interface of the CA, like the RA servlet of the CA. */
  private static void serveRa(HttpExchange exchange, SdkResponder responder,
                              X509Certificate clientCert) throws IOException {
    try {
      byte[] request;
      try (InputStream in = exchange.getRequestBody()) {
        request = in.readAllBytes();
      }
      boolean post = "POST".equalsIgnoreCase(exchange.getRequestMethod());
      String path = exchange.getRequestURI().getPath().substring("/ra".length());

      TestHttpRequest httpRequest = new TestHttpRequest(exchange.getRequestMethod());
      httpRequest.setCertificateChain(clientCert);
      SdkResponse response = responder.service(path, post ? request : null, httpRequest);

      byte[] body = response == null ? new byte[0] : response.encode();
      int status = (response instanceof ErrorResponse) ? 400 : 200;
      exchange.getResponseHeaders().set("Content-Type", "application/cbor");
      exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
      if (body.length > 0) {
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(body);
        }
      }
    } catch (Exception ex) {
      throw new IOException(ex);
    } finally {
      exchange.close();
    }
  }

  /** A clock that the tests can advance. */
  public static final class TestClock extends Clock {

    private volatile Duration offset = Duration.ZERO;

    public void advance(Duration duration) {
      offset = offset.plus(duration);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return Instant.now().plus(offset);
    }

  }

}
