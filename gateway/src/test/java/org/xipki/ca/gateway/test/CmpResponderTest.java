// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.function.ThrowingRunnable;
import org.xipki.asn1.cmp.Controls;
import org.xipki.asn1.cmp.PKIFailureInfo;
import org.xipki.asn1.cms.IssuerAndSerialNumber;
import org.xipki.asn1.crmf.CertRequest;
import org.xipki.asn1.crmf.CertTemplate;
import org.xipki.asn1.crmf.DhSigStatic;
import org.xipki.asn1.crmf.POPOSigningKey;
import org.xipki.asn1.crmf.ProofOfPossession;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.X509CertificationRequestInfo;
import org.xipki.asn1.x500.AttributeTypeAndValue;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.X509CertificateList;
import org.xipki.c509.kem.C509KemChall;
import org.xipki.ca.gateway.CaNameSigners;
import org.xipki.ca.gateway.KemChallengeStore;
import org.xipki.ca.gateway.KemPopHandler;
import org.xipki.ca.gateway.cmp.CmpControl;
import org.xipki.ca.gateway.cmp.CmpHttpServlet;
import org.xipki.ca.gateway.cmp.CmpProtocolConf;
import org.xipki.ca.gateway.cmp.CmpResponder;
import org.xipki.cmp.client.CertIdOrError;
import org.xipki.cmp.client.EnrollCertRequest;
import org.xipki.cmp.client.EnrollCertResult;
import org.xipki.cmp.client.PkiErrorException;
import org.xipki.cmp.client.Requestor;
import org.xipki.cmp.client.internal.CmpClientImpl;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.asn1.x509.id.XipkiOIDs;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.auth.SimpleRequestorAuthenticator;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.cmp.CertificateRequestMessage;
import org.xipki.pkix.kem.KemPop;
import org.xipki.pkix.kem.KemPopSigner;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Collections;

/**
 * The CMP responder of the gateway ({@link CmpResponder}, {@link CmpHttpServlet}) with the CMP
 * client of pki-client ({@link CmpClientImpl}), against the CA of {@link GatewayTestEnv}.
 * Requests and responses are protected by signatures.
 *
 * @author Lijun Liao (xipki)
 */
public class CmpResponderTest {

  private static final String CA = GatewayTestEnv.CA;

  private static final String PROFILE = GatewayTestEnv.PROFILE;

  private static final String SIG_ALGO = "SHA256withECDSA";

  private static final String PBM_USER = "cmp-user";

  private static final String PBM_PASSWORD = "cmp-password";

  /** Enrollment at all CAs, revocation ({@code revokeCas}) only at another CA. */
  private static final String PBM_USER_OTHER_CA = "cmp-user-other-ca";

  private static final String PBM_PASSWORD_OTHER_CA = "cmp-password-other-ca";

  private static GatewayTestEnv env;

  private static ServletTestServer server;

  private static CmpClientImpl client;

  private static Requestor.SignatureCmpRequestor requestor;

  private static Requestor.SignatureCmpRequestor unknownRequestor;

  private static X509Cert caCert;

  private static X509Cert responderCert;

  private static KemChallengeStore cmpKemChallenges;

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv();
    SecurityFactory securityFactory = env.ca().securities().securityFactory();
    caCert = env.ca().caCert();

    ConcurrentSigner responderSigner = newSigner(securityFactory);
    responderCert = responderSigner.cert().x509();
    ConcurrentSigner requestorSigner = newSigner(securityFactory);
    ConcurrentSigner unknownSigner = newSigner(securityFactory);

    // the requestor is permitted for CMP by its certificate
    Path workDir = env.ca().workDir();
    Path requestorsConf = workDir.resolve("cmp-requestors.json");
    Files.writeString(requestorsConf, "{\"passwords\": [{\"user\": \"" + PBM_USER
        + "\", \"password\": \"" + PBM_PASSWORD + "\",\n"
        + "  \"protocols\": [\"CMP\"], \"permissions\": [\"ALL\"],\n"
        + "  \"caProfiles\": [{\"ca\": \"ALL\", \"profiles\": [\"ALL\"]}]},\n"
        + " {\"user\": \"" + PBM_USER_OTHER_CA + "\", \"password\": \"" + PBM_PASSWORD_OTHER_CA
        + "\",\n"
        + "  \"protocols\": [\"CMP\"], \"permissions\": [\"ALL\"],\n"
        + "  \"caProfiles\": [{\"ca\": \"ALL\", \"profiles\": [\"ALL\"]}],\n"
        + "  \"revokeCas\": [\"otherca\"]}],\n"
        + "\"certs\": [{\"cert\": {\"binary\": \""
        + Base64.encodeToString(requestorSigner.cert().x509().getEncoded()) + "\"},\n"
        + "  \"protocols\": [\"CMP\"], \"permissions\": [\"ALL\"],\n"
        + "  \"caProfiles\": [{\"ca\": \"ALL\", \"profiles\": [\"ALL\"]}]}]}\n");
    SimpleRequestorAuthenticator authenticator = new SimpleRequestorAuthenticator();
    authenticator.init(requestorsConf.toString(), null);

    // as in the shipped cmp-gateway.json
    CmpControl cmpControl = new CmpControl(CmpProtocolConf.CmpControlConf.parse(
        JsonParser.parseMap("{\"messageTimeBias\": 300, \"confirmWaitTime\": 300,"
            + " \"requestSigAlgos\": [\"RSA-SHA256\", \"ECDSA-SHA256\"],"
            + " \"requestPbmMacs\": [\"HMAC-SHA256\"], \"requestPbmOwfs\": [\"SHA256\"],"
            + " \"responsePbmMac\": \"HMAC-SHA256\", \"responsePbmOwf\": \"SHA256\","
            + " \"responsePbmIterationCount\": 10240,"
            + " \"requestPbmMaxIterationCount\": 100000}", false)));
    cmpKemChallenges = new KemChallengeStore(Duration.ofMinutes(5), Duration.ofMinutes(1), 10,
        Clock.systemUTC(), false);
    CmpResponder responder = new CmpResponder(cmpControl, env.sdk(), securityFactory,
        new CaNameSigners(responderSigner, null), authenticator, env.popControl(),
        new KemPopHandler(cmpKemChallenges));
    server = new ServletTestServer("/cmp", new CmpHttpServlet(false, null, responder)::service,
        null);

    // with an empty ssl block: without it the client cannot be initialized (C1)
    client = newClient(clientConf(responderCert, ", \"ssl\": {}"));

    requestor = new Requestor.SignatureCmpRequestor(requestorSigner);
    unknownRequestor = new Requestor.SignatureCmpRequestor(unknownSigner);
  }

  @AfterClass
  public static void shutdown() {
    if (client != null) {
      client.close();
    }
    if (server != null) {
      server.close();
    }
    if (cmpKemChallenges != null) {
      cmpKemChallenges.close();
    }
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void enrollWithCsr() throws Exception {
    X509Cert cert = enroll("cmp1.example.org");
    cert.verify(caCert.publicKey());
    Assert.assertEquals(caCert.subject(), cert.issuer());
    Assert.assertNotNull(env.ca().caManager().getCert(CA, cert.serialNumber()));
  }

  @Test
  public void revokeAndUnsuspend() throws Exception {
    BigInteger serial = enroll("cmp-revoke.example.org").serialNumber();

    CertIdOrError result = client.revokeCert(CA, requestor, caCert, serial,
        CrlReason.CERTIFICATE_HOLD.code(), null, null);
    Assert.assertNull("revocation error", result.error());
    Assert.assertTrue(env.ca().caManager().getCert(CA, serial).isRevoked());

    result = client.unsuspendCert(CA, requestor, caCert, serial, null);
    Assert.assertNull("unsuspend error", result.error());
    Assert.assertFalse(env.ca().caManager().getCert(CA, serial).isRevoked());
  }

  @Test
  public void revokeNotAllowedAtCa() throws Exception {
    BigInteger serial = enroll("cmp-revoke-ca.example.org").serialNumber();
    Requestor other = new Requestor.PbmMacCmpRequestor(PBM_PASSWORD_OTHER_CA.toCharArray(),
        PBM_USER_OTHER_CA.getBytes(StandardCharsets.UTF_8), HashAlgo.SHA256, 10240,
        SignAlgo.HMAC_SHA256);

    assertNotAuthorized(() -> client.revokeCert(CA, other, caCert, serial,
        CrlReason.CERTIFICATE_HOLD.code(), null, null));
    Assert.assertFalse(env.ca().caManager().getCert(CA, serial).isRevoked());

    // revoked by a permitted requestor, the other one cannot unsuspend it
    CertIdOrError result = client.revokeCert(CA, requestor, caCert, serial,
        CrlReason.CERTIFICATE_HOLD.code(), null, null);
    Assert.assertNull("revocation error", result.error());
    assertNotAuthorized(() -> client.unsuspendCert(CA, other, caCert, serial, null));
    Assert.assertTrue(env.ca().caManager().getCert(CA, serial).isRevoked());

    result = client.unsuspendCert(CA, requestor, caCert, serial, null);
    Assert.assertNull("unsuspend error", result.error());
  }

  @Test
  public void revokeWithIssuerOfOtherCa() throws Exception {
    BigInteger serial = enroll("cmp-revoke-issuer.example.org").serialNumber();
    // the issuer and AKI of a certificate other than the one of the CA in the URL
    assertNotAuthorized(() -> client.revokeCert(CA, requestor, responderCert, serial,
        CrlReason.CERTIFICATE_HOLD.code(), null, null));
    Assert.assertFalse(env.ca().caManager().getCert(CA, serial).isRevoked());
  }

  private static void assertNotAuthorized(ThrowingRunnable r) {
    PkiErrorException ex = Assert.assertThrows(PkiErrorException.class, r);
    Assert.assertTrue(ex.getMessage(), ex.pkiFailureInfo().hasFlag(PKIFailureInfo.notAuthorized));
  }

  @Test
  public void enrollWithPasswordBasedMac() throws Exception {
    EnrollCertResult result = client.enrollCert(CA, pbmRequestor(PBM_PASSWORD),
        csr("cmp-pbm.example.org"), PROFILE, null, null, null);
    EnrollCertResult.CertifiedKeyPairOrError certOrError =
        result.getCertOrError(result.allIds().iterator().next());
    Assert.assertNull("error", certOrError.error());
    certOrError.certificate().verify(caCert.publicKey());
  }

  @Test
  public void wrongPasswordIsRejected() {
    Assert.assertThrows(Exception.class, () -> client.enrollCert(CA, pbmRequestor("wrong"),
        csr("cmp-pbm-wrong.example.org"), PROFILE, null, null, null));
  }

  @Test
  public void caCertAndCrl() throws Exception {
    Assert.assertEquals(caCert, client.caCert(CA, null));
    env.ca().caManager().generateCrlOnDemand(CA);
    X509CertificateList crl = client.downloadCrl(CA, null);
    Assert.assertNotNull(crl);
  }

  @Test
  public void unknownRequestorIsRejected() throws Exception {
    Assert.assertThrows(PkiErrorException.class, () -> client.enrollCert(CA, unknownRequestor,
        csr("unknown.example.org"), PROFILE, null, null, null));
  }

  @Test
  public void unknownCaIsRejected() {
    Assert.assertThrows(Exception.class, () -> client.enrollCert("no-such-ca", requestor,
        csr("x.example.org"), PROFILE, null, null, null));
  }

  @Test
  public void clientWithoutSslConf() throws Exception {
    CmpClientImpl noSslClient = newClient(clientConf(responderCert, ""));
    try {
      Assert.assertEquals(caCert, noSslClient.caCert(CA, null));
    } finally {
      noSslClient.close();
    }
  }

  /**
   * KEM-based POP via CMP (kemc): the KEM challenge from the gateway (genm), then the enrollment
   * (p10cr) with the CSR that refers to the key of the challenge and is protected by a MAC.
   */
  @Test
  public void kemcP10cr() throws Exception {
    for (KeySpec keySpec : new KeySpec[] {KeySpec.MLKEM768, KeySpec.X25519}) {
      KemClient kc = kemChallenge(keySpec);
      byte[] nonce = nonce();
      X509CertificationRequestInfo info = new X509CertificationRequestInfo(
          new X500Name("CN=cmp-kemc-p10-" + keySpec + ".example.org,O=myorg,C=DE"), kc.keyRef(),
          new Attribute.Set0(Collections.singletonList(Attribute.createNoParse(
              AttributeOIDs.id_cmc_senderNonce, new Asn1OctetString(nonce)))));
      KemPopSigner signer = kc.signer(nonce);
      X509CertificationRequest csr = new X509CertificationRequest(info, signer.x509Algorithm(),
          signer.atomicX509Sign(info.getEncoded()));

      EnrollCertResult result = client.enrollCert(CA, requestor, csr,
          GatewayTestEnv.PROFILE_KEX, null, null, null);
      EnrollCertResult.CertifiedKeyPairOrError certOrError =
          result.getCertOrError(result.allIds().iterator().next());
      Assert.assertNull(keySpec + ": error", certOrError.error());
      Assert.assertEquals(keySpec.name(), kc.publicKey,
          certOrError.certificate().subjectPublicKeyInfo());
    }
  }

  /**
   * KEM-based POP via CMP (kemc) in CRMF: the key reference in the CertTemplate, the nonce in the
   * control id-cmc-senderNonce, and the MAC over the CertRequest in the POPOSigningKey.
   */
  @Test
  public void kemcCrmf() throws Exception {
    for (KeySpec keySpec : new KeySpec[] {KeySpec.MLKEM768, KeySpec.X25519}) {
      KemClient kc = kemChallenge(keySpec);
      EnrollCertResult.CertifiedKeyPairOrError certOrError = crmfEnroll(kc,
          "CN=cmp-kemc-crmf-" + keySpec + ".example.org,O=myorg,C=DE", kc.secret);
      Assert.assertNull(keySpec + ": error", certOrError.error());
      Assert.assertEquals(keySpec.name(), kc.publicKey,
          certOrError.certificate().subjectPublicKeyInfo());

      // a challenge can be used only once
      certOrError = crmfEnroll(kc, "CN=cmp-kemc-crmf-again.example.org,O=myorg,C=DE", kc.secret);
      Assert.assertNotNull(keySpec + ": challenge used twice", certOrError.error());
      Assert.assertTrue(certOrError.error().pkiFailureInfo().hasFlag(PKIFailureInfo.badPOP));
    }
  }

  @Test
  public void kemcCrmfWithWrongMacIsRejected() throws Exception {
    KemClient kc = kemChallenge(KeySpec.MLKEM768);
    // a shared secret other than the encapsulated one (e.g. a client without the private key)
    EnrollCertResult.CertifiedKeyPairOrError certOrError = crmfEnroll(kc,
        "CN=cmp-kemc-wrong.example.org,O=myorg,C=DE", new byte[kc.secret.length]);
    Assert.assertNotNull("error", certOrError.error());
    Assert.assertTrue(certOrError.error().pkiFailureInfo().hasFlag(PKIFailureInfo.badPOP));
  }

  @Test
  public void kemcForSigningKeyIsRejected() throws Exception {
    SubjectPublicKeyInfo spki = KeyUtil.generateX509KeyPair2(KeySpec.ED25519)
        .subjectPublicKeyInfo().x509();
    PkiErrorException ex = Assert.assertThrows(PkiErrorException.class,
        () -> client.kemChallenge(CA, requestor, spki, GatewayTestEnv.PROFILE_KEX, null));
    Assert.assertTrue(ex.pkiFailureInfo().hasFlag(PKIFailureInfo.badRequest));
  }

  /**
   * DH-based POP in CRMF with an unsuitable subject key, and without the (optional) issuer and
   * serial number of the static DH key: badPOP, no system failure.
   */
  @Test
  public void malformedDhPopInCrmfIsRejected() throws Exception {
    byte[] hashValue = new byte[64];
    DhSigStatic withIsn = new DhSigStatic(
        new IssuerAndSerialNumber(env.dhPopCert().x509().getCert()), hashValue);
    assertBadDhPop(KeySpec.RSA2048, withIsn);
    assertBadDhPop(KeySpec.P256, withIsn);
    assertBadDhPop(KeySpec.X25519, new DhSigStatic(hashValue));
  }

  private static void assertBadDhPop(KeySpec keySpec, DhSigStatic dhSig) throws Exception {
    CertTemplate template = new CertTemplate();
    template.setSubject(new X500Name("CN=cmp-dhpop.example.org,O=myorg,C=DE"));
    template.setPublicKey(KeyUtil.generateX509KeyPair2(keySpec).subjectPublicKeyInfo().x509());
    CertRequest certReq = new CertRequest(1, template, null);
    ProofOfPossession pop = ProofOfPossession.ofSignature(new POPOSigningKey(null,
        new AlgorithmIdentifier(XipkiOIDs.id_alg_dhPop_x25519), dhSig.getEncoded()));

    EnrollCertRequest request = new EnrollCertRequest(EnrollCertRequest.EnrollType.CERT_REQ);
    request.addRequestEntry(new EnrollCertRequest.Entry("id-1", GatewayTestEnv.PROFILE_KEX,
        certReq, pop));
    EnrollCertResult.CertifiedKeyPairOrError certOrError =
        client.enrollCerts(CA, requestor, request, null).getCertOrError("id-1");
    Assert.assertNotNull(keySpec + ": error", certOrError.error());
    Assert.assertTrue(keySpec + ": " + certOrError.error(),
        certOrError.error().pkiFailureInfo().hasFlag(PKIFailureInfo.badPOP));
  }

  /** A client with a KEM or static DH key pair and its KEM challenge. */
  private static final class KemClient {

    final SubjectPublicKeyInfo publicKey;

    final C509KemChall challenge;

    final byte[] secret;

    KemClient(SubjectPublicKeyInfo publicKey, C509KemChall challenge, byte[] secret) {
      this.publicKey = publicKey;
      this.challenge = challenge;
      this.secret = secret;
    }

    SubjectPublicKeyInfo keyRef() {
      return new SubjectPublicKeyInfo(
          new AlgorithmIdentifier(XipkiOIDs.id_alg_kemKeyRef), challenge.keyId());
    }

    KemPopSigner signer(byte[] nonce) {
      return signer(nonce, secret);
    }

    KemPopSigner signer(byte[] nonce, byte[] secret) {
      return new KemPopSigner(SignAlgo.HMAC_SHA256, challenge.keyId(), challenge.serverId(),
          nonce, challenge.encapsulation(), secret);
    }

  }

  private static KemClient kemChallenge(KeySpec keySpec) throws Exception {
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateX509KeyPair2(keySpec);
    SubjectPublicKeyInfo spki = kp.subjectPublicKeyInfo().x509();
    C509KemChall challenge = C509KemChall.parse(
        client.kemChallenge(CA, requestor, spki, GatewayTestEnv.PROFILE_KEX, null));
    Assert.assertArrayEquals(HashAlgo.SHA256.hash(spki.getEncoded()), challenge.keyId());
    byte[] secret = KemPop.decapsulate(keySpec,
        PrivateKeyInfo.fromPrivateKey(kp.keypair().getPrivate()),
        SubjectPublicKeyInfoVariant.ofX509(spki), challenge.encapsulation());
    return new KemClient(spki, challenge, secret);
  }

  private static EnrollCertResult.CertifiedKeyPairOrError crmfEnroll(
      KemClient kc, String subject, byte[] secret) throws Exception {
    byte[] nonce = nonce();
    CertTemplate template = new CertTemplate();
    template.setSubject(new X500Name(subject));
    template.setPublicKey(kc.keyRef());
    CertRequest certReq = new CertRequest(1, template, new Controls(AttributeTypeAndValue.build(
        AttributeOIDs.id_cmc_senderNonce, new Asn1OctetString(nonce))));
    KemPopSigner signer = kc.signer(nonce, secret);
    ProofOfPossession pop = ProofOfPossession.ofSignature(
        CertificateRequestMessage.buildSigningKeyPop(certReq, signer));

    EnrollCertRequest request = new EnrollCertRequest(EnrollCertRequest.EnrollType.CERT_REQ);
    request.addRequestEntry(new EnrollCertRequest.Entry("id-1", GatewayTestEnv.PROFILE_KEX,
        certReq, pop));
    EnrollCertResult result = client.enrollCerts(CA, requestor, request, null);
    return result.getCertOrError("id-1");
  }

  private static byte[] nonce() {
    byte[] nonce = new byte[KemPop.ID_LENGTH];
    new SecureRandom().nextBytes(nonce);
    return nonce;
  }

  /** The HTTP errors of the CMP servlet ({@code CmpHttpServlet}). */
  @Test
  public void httpErrors() throws Exception {
    byte[] garbage = {0x30, 0x03, 0x02, 0x01, 0x01};
    String ct = "application/pkixcmp";
    Assert.assertEquals(405, httpStatus("GET", CA, null, null));
    Assert.assertEquals(415, httpStatus("POST", CA, "application/octet-stream", garbage));
    Assert.assertEquals(415, httpStatus("POST", CA, null, garbage));
    // no CA in the path
    Assert.assertEquals(404, httpStatus("POST", "", ct, garbage));
    // not a PKIMessage
    Assert.assertEquals(400, httpStatus("POST", CA, ct, garbage));
  }

  private static int httpStatus(String method, String path, String contentType, byte[] body)
      throws Exception {
    java.net.HttpURLConnection conn = (java.net.HttpURLConnection)
        java.net.URI.create(server.url() + path).toURL().openConnection();
    conn.setRequestMethod(method);
    if (contentType != null) {
      conn.setRequestProperty("Content-Type", contentType);
    }
    if (body != null) {
      conn.setDoOutput(true);
      try (java.io.OutputStream out = conn.getOutputStream()) {
        out.write(body);
      }
    }
    try {
      return conn.getResponseCode();
    } finally {
      conn.disconnect();
    }
  }

  private static String clientConf(X509Cert responderCert, String extra) throws Exception {
    return "{\"sendRequestorCert\": true, \"responder\": {"
        + "\"url\": \"" + server.url() + "\", \"signature\": {"
        + "\"cert\": {\"binary\": \"" + Base64.encodeToString(responderCert.getEncoded())
        + "\"}, \"signatureAlgos\": [\"" + SIG_ALGO + "\"]},"
        + " \"pbmMac\": {\"owfAlgos\": [\"SHA256\"], \"macAlgos\": [\"HMAC-SHA256\"]}}"
        + extra + "}";
  }

  private static CmpClientImpl newClient(String conf) throws Exception {
    Path file = Files.createTempFile(env.ca().workDir(), "cmp-client", ".json");
    Files.writeString(file, conf);
    CmpClientImpl ret = new CmpClientImpl();
    ret.setSecurityFactory(env.ca().securities().securityFactory());
    ret.setConfFile(file.toString());
    ret.init();
    return ret;
  }

  private static X509Cert enroll(String commonName) throws Exception {
    EnrollCertResult result = client.enrollCert(CA, requestor, csr(commonName), PROFILE,
        null, null, null);
    String id = result.allIds().iterator().next();
    EnrollCertResult.CertifiedKeyPairOrError certOrError = result.getCertOrError(id);
    Assert.assertNull("error", certOrError.error());
    return certOrError.certificate();
  }

  private static Requestor pbmRequestor(String password) {
    return new Requestor.PbmMacCmpRequestor(password.toCharArray(),
        PBM_USER.getBytes(StandardCharsets.UTF_8), HashAlgo.SHA256, 10240,
        SignAlgo.HMAC_SHA256);
  }

  private static X509CertificationRequest csr(String commonName) throws Exception {
    return X509Util.parseCsr(GatewayTestEnv.newCsr("CN=" + commonName + ",O=myorg,C=DE"));
  }

  private static ConcurrentSigner newSigner(SecurityFactory securityFactory) throws Exception {
    char[] password = "CHANGEIT".toCharArray();
    byte[] keystore = KeyUtil.generateX509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters(password)).keystore();
    SignerConf conf = new SignerConf("password=CHANGEIT,algo=" + SIG_ALGO
        + ",keystore=base64:" + Base64.encodeToString(keystore));
    return securityFactory.createSigner("pkcs12", conf, (CertVariant) null);
  }

}
