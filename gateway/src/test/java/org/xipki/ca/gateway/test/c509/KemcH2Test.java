// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.attr.C509Attribute;
import org.xipki.c509.attr.C509Attributes;
import org.xipki.c509.attr.C509ExtensionRequest;
import org.xipki.c509.attr.C509KemPopNonce;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.csr.C509TBSCertificationRequest;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.kem.C509KemChall;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstAttributeType;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.gateway.est.C509EstResponder;
import org.xipki.ca.gateway.test.TestHttpRequest;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.C509BytesSubjectPublicKeyInfo;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstPublicKeyAlgorithm;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.x509.ECPrivateKey;
import org.xipki.codec.x509.MlkemPrivateKey;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KemUtil;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.kem.DhKem;
import org.xipki.pkix.kem.KemPop;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.http.HttpResponse;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The KEM challenge /kemc of draft-liao-ace-est-c509 and the following enrollment with
 * the key reference kemKeyRef, via the C509 EST API ({@link C509EstResponder}).
 *
 * @author Lijun Liao (xipki)
 */
public class KemcH2Test {

  private static final String CT_PUBKEY = "application/cose-c509-pubkey+cbor";

  private static final String CT_CSR = "application/cose-c509-pkcs10+cbor";

  private static final String KEX = "/" + GatewayTestEnv.PROFILE_KEX;

  private static final SecureRandom RND = new SecureRandom();

  private static GatewayTestEnv env;

  private static C509EstResponder responder;

  /** A client of the KEM challenge: key pair, challenge and decapsulated secret. */
  private static final class Client {

    final KeySpec keySpec;

    final KeyPair keyPair;

    final C509SubjectPublicKeyInfo publicKey;

    C509KemChall challenge;

    byte[] secret;

    Client(KeySpec keySpec) throws Exception {
      this.keySpec = keySpec;
      this.keyPair = KeyUtil.generateKeyPair(keySpec);
      this.publicKey = KeyUtil.createC509SubjectPublicKeyInfo(keyPair.getPublic());
    }

  }

  @BeforeClass
  public static void init() throws Exception {
    env = new GatewayTestEnv();
    responder = env.estResponder();
  }

  /** Each test starts without outstanding KEM challenges. */
  @Before
  public void expireChallenges() {
    env.clock().advance(Duration.ofMinutes(10));
    env.kemChallenges().removeExpired();
    Assert.assertEquals(0, env.kemChallenges().size());
    env.restKemChallenges().removeExpired();
    Assert.assertEquals(0, env.restKemChallenges().size());
  }

  @AfterClass
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void capsListsKemc() {
    HttpResponse resp = service("/caps", null, req("GET"));
    Assert.assertTrue(new String(resp.body(), StandardCharsets.US_ASCII).contains("kemc\r\n"));
  }

  @Test
  public void enrollMlkem768() throws Exception {
    assertEnroll(KEX, KeySpec.MLKEM768, "kemc-mlkem.example.org");
  }

  @Test
  public void enrollX25519() throws Exception {
    assertEnroll(KEX, KeySpec.X25519, "kemc-x25519.example.org");
  }

  @Test
  public void enrollP256() throws Exception {
    assertEnroll("", KeySpec.P256, "kemc-p256.example.org");
  }

  @Test
  public void enrollSm2() throws Exception {
    assertEnroll("", KeySpec.SM2, "kemc-sm2.example.org");
  }

  @Test
  public void enrollBrainpoolP256r1() throws Exception {
    assertEnroll("", KeySpec.BRAINPOOLP256R1, "kemc-bp256.example.org");
  }

  /** Over HTTPS the request body is base64-encoded (RFC 8951), white space is tolerated. */
  @Test
  public void base64Request() throws Exception {
    for (boolean lineBreaks : new boolean[]{false, true}) {
      Client client = new Client(KeySpec.X25519);
      byte[] body = Base64.encodeToByte(client.publicKey.getEncoded(), lineBreaks);
      HttpResponse resp = service(KEX + "/kemc", body, post(CT_PUBKEY));
      Assert.assertEquals("line breaks: " + lineBreaks, 200, resp.statusCode());
      client.challenge = C509KemChall.parse(resp.body());
      Assert.assertArrayEquals(HashAlgo.SHA256.hash(client.publicKey.getEncoded()),
          client.challenge.keyId());
      client.secret = decap(client);

      byte[] csr = Base64.encodeToByte(
          kemCsr(client, "CN=kemc-b64.example.org,O=myorg,C=DE", null).getEncoded(), lineBreaks);
      resp = service(KEX + "/simpleenroll", csr, post(CT_CSR));
      Assert.assertEquals("line breaks: " + lineBreaks, 200, resp.statusCode());
    }
  }

  @Test
  public void reenroll() throws Exception {
    C509Cert old = assertEnroll(KEX, KeySpec.X25519, "kemc-reenroll.example.org");

    Client client = challenge(KEX, KeySpec.X25519);
    // the old certificate is identified by the subject and the subjectAltName
    C509Extension san = old.getCert().extensions().get(ConstExtensionId.subjectAltName);
    HttpResponse resp = service(KEX + "/simplereenroll",
        kemCsr(client, "CN=kemc-reenroll.example.org,O=myorg,C=DE", null, san).getEncoded(),
        post(CT_CSR));
    Assert.assertEquals(200, resp.statusCode());
    C509Cert renewed = C509Util.parseCert(resp.body());
    Assert.assertEquals(old.subject(), renewed.subject());
    Assert.assertEquals(client.publicKey, renewed.subjectPublicKeyInfo());
  }

  @Test
  public void challengeFormat() throws Exception {
    Client client = new Client(KeySpec.MLKEM768);
    byte[] body = client.publicKey.getEncoded();
    HttpResponse resp = service(KEX + "/kemc", body, post(CT_PUBKEY));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/c509-kemchall+cbor", resp.contentType());
    C509KemChall challenge = C509KemChall.parse(resp.body());
    Assert.assertArrayEquals(HashAlgo.SHA256.hash(body), challenge.keyId());
    Assert.assertArrayEquals(env.kemChallenges().serverId(), challenge.serverId());
    Assert.assertEquals(Long.valueOf(300), challenge.lifetime());
  }

  /** The EST server supports hmacWithSHA256, hmacWithSHA384 and hmacWithSHA512. */
  @Test
  public void macAlgorithms() throws Exception {
    int i = 0;
    for (int macAlg : new int[]{ConstSignatureAlgorithm.hmacWithSHA256,
        ConstSignatureAlgorithm.hmacWithSHA384, ConstSignatureAlgorithm.hmacWithSHA512}) {
      Client client = challenge(KEX, KeySpec.MLKEM768);
      HttpResponse resp = service(KEX + "/simpleenroll", kemCsr(client,
          "CN=kemc-mac" + (i++) + ".example.org,O=myorg,C=DE", null, macAlg).getEncoded(),
          post(CT_CSR));
      Assert.assertEquals(ConstSignatureAlgorithm.describe(macAlg), 200, resp.statusCode());
    }
  }

  @Test
  public void unsupportedMacAlgorithmIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    // a signature algorithm instead of a MAC algorithm, the tag is an HMAC-SHA256
    assertBadPop(kemCsr(client, "CN=kemc-macalg.example.org,O=myorg,C=DE", null,
        ConstSignatureAlgorithm.ecdsa_with_SHA256));
  }

  // ---------------------------------------------------------------- rejected challenges

  @Test
  public void signatureKeyIsBadRequest() throws Exception {
    Client client = new Client(KeySpec.ED25519);
    Assert.assertEquals(400, service("/kemc", client.publicKey.getEncoded(), post(CT_PUBKEY))
        .statusCode());
  }

  @Test
  public void invalidPublicKeyIsBadRequest() {
    Assert.assertEquals(400, service("/kemc", new byte[] {1, 2, 3}, post(CT_PUBKEY))
        .statusCode());
    Assert.assertEquals(400, service("/kemc", null, post(CT_PUBKEY)).statusCode());
  }

  /** The ML-KEM public key must pass the encapsulation key check of FIPS 203. */
  @Test
  public void invalidMlkemKeyIsBadRequest() throws Exception {
    byte[] ek = KemPop.rawPublicKey(SubjectPublicKeyInfoVariant.ofC509(
        new Client(KeySpec.MLKEM768).publicKey));
    ek[0] = (byte) 0xFF;
    ek[1] |= 0x0F;
    C509SubjectPublicKeyInfo bad = new C509BytesSubjectPublicKeyInfo(
        ConstPublicKeyAlgorithm.ML_KEM_768, ek);
    Assert.assertEquals(400, service(KEX + "/kemc", bad.getEncoded(), post(CT_PUBKEY))
        .statusCode());
  }

  @Test
  public void wrongContentTypeIsRejected() throws Exception {
    Client client = new Client(KeySpec.X25519);
    Assert.assertEquals(415, service(KEX + "/kemc", client.publicKey.getEncoded(), post(CT_CSR))
        .statusCode());
  }

  @Test
  public void unsupportedKemIsNotImplemented() throws Exception {
    // frp256v1 is an EC key without DHKEM. [1 (secp256r1), point] -> [27 (frp256v1), point]:
    // the point is not checked to be on the curve, and the algorithm is checked first
    byte[] p256 = new Client(KeySpec.P256).publicKey.getEncoded();
    Assert.assertEquals(ConstPublicKeyAlgorithm.ec_secp256r1, p256[1]);
    byte[] frp256 = new byte[p256.length + 1];
    frp256[0] = p256[0];
    frp256[1] = 0x18; // uint in the next byte
    frp256[2] = ConstPublicKeyAlgorithm.ec_frp256v1;
    System.arraycopy(p256, 2, frp256, 3, p256.length - 2);
    Assert.assertEquals(501, service("/kemc", frp256, post(CT_PUBKEY)).statusCode());
  }

  @Test
  public void tooManyChallenges() throws Exception {
    for (int i = 0; i < GatewayTestEnv.MAX_KEM_CHALLENGES; i++) {
      challenge(KEX, KeySpec.X25519);
    }
    Client client = new Client(KeySpec.X25519);
    Assert.assertEquals(429, service(KEX + "/kemc", client.publicKey.getEncoded(),
        post(CT_PUBKEY)).statusCode());
  }

  // ---------------------------------------------------------------- rejected enrollments

  @Test
  public void wrongMacIsRejectedAndChallengeIsUsedUp() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    byte[] wrongSecret = client.secret.clone();
    wrongSecret[0] ^= 1;
    byte[] right = client.secret;
    client.secret = wrongSecret;
    assertBadPop(kemCsr(client, "CN=kemc-wrongmac.example.org,O=myorg,C=DE", null));

    // the challenge has been deleted, also the right MAC fails now
    client.secret = right;
    assertBadPop(kemCsr(client, "CN=kemc-wrongmac.example.org,O=myorg,C=DE", null));
  }

  @Test
  public void reusedChallengeIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    C509CertificationRequest csr = kemCsr(client, "CN=kemc-reuse.example.org,O=myorg,C=DE",
        null);
    Assert.assertEquals(200, service(KEX + "/simpleenroll", csr.getEncoded(), post(CT_CSR))
        .statusCode());
    assertBadPop(csr);
  }

  @Test
  public void otherRequestorIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    byte[] csr = kemCsr(client, "CN=kemc-other.example.org,O=myorg,C=DE", null).getEncoded();
    // the requestor without enrollment permission gets 403 before the challenge is looked up
    Assert.assertNotEquals(200, service(KEX + "/simpleenroll", csr,
        new TestHttpRequest("POST").clientCert(env.estClientCertNoEnroll())
            .header("Content-Type", CT_CSR)).statusCode());
    // the challenge of the right requestor is still there
    Assert.assertEquals(200, service(KEX + "/simpleenroll", csr, post(CT_CSR)).statusCode());
  }

  @Test
  public void expiredChallengeIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    env.clock().advance(Duration.ofMinutes(5));
    assertBadPop(kemCsr(client, "CN=kemc-expired.example.org,O=myorg,C=DE", null));
  }

  @Test
  public void missingNonceIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    assertBadPop(kemCsr(client, "CN=kemc-nonce.example.org,O=myorg,C=DE", new byte[0]));
  }

  @Test
  public void unknownKeyIdIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    client.challenge = new C509KemChall(new byte[32], client.challenge.serverId(),
        client.challenge.encapsulation(), null);
    assertBadPop(kemCsr(client, "CN=kemc-keyid.example.org,O=myorg,C=DE", null));
  }

  @Test
  public void nonceInSignedCsrIsRejected() throws Exception {
    C509CertificationRequest signed = C509CertificationRequest.parse(
        GatewayTestEnv.newCsr("CN=kemc-signed.example.org,O=myorg,C=DE"));
    List<C509Attribute> attrs = new ArrayList<>(signed.body().attributes().asList());
    attrs.add(new C509Attribute(ConstAttributeType.kemPopNonce, new C509KemPopNonce(nonce())));
    C509TBSCertificationRequest body = new C509TBSCertificationRequest(signed.type(),
        signed.signatureAlgorithm(), signed.subject(), signed.subjectPublicKey(),
        new C509Attributes(attrs));
    // the signature does not matter, the request is rejected before
    HttpResponse resp = service("/simpleenroll",
        new C509CertificationRequest(body, signed.signature()).getEncoded(), post(CT_CSR));
    Assert.assertEquals(400, resp.statusCode());
  }

  @Test
  public void kemKeyRefInServerKeygenIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    HttpResponse resp = service(KEX + "/serverkeygen",
        kemCsr(client, "CN=kemc-skg.example.org,O=myorg,C=DE", null).getEncoded(),
        post(CT_CSR));
    Assert.assertEquals(400, resp.statusCode());
  }

  // ---------------------------------------------------------------- REST (/crest/)

  @Test
  public void restEnroll() throws Exception {
    for (KeySpec keySpec : new KeySpec[]{KeySpec.MLKEM768, KeySpec.X25519, KeySpec.P256}) {
      // the profile kex is for X25519 and ML-KEM keys, the default profile for EC keys
      String prefix = keySpec == KeySpec.P256 ? "" : KEX;
      Client client = restChallenge(prefix, keySpec);
      HttpResponse resp = restService(prefix + "/enroll-cert", kemCsr(client,
          "CN=rest-kemc-" + keySpec.name().toLowerCase() + ".example.org,O=myorg,C=DE", null)
          .getEncoded(), restPost(CT_CSR));
      Assert.assertEquals(keySpec.name(), 200, resp.statusCode());
      Assert.assertEquals("application/cose-c509-cert+cbor", resp.contentType());
      C509Cert cert = C509Util.parseCert(resp.body());
      Assert.assertEquals(keySpec.name(), client.publicKey, cert.subjectPublicKeyInfo());
    }
  }

  @Test
  public void restRekey() throws Exception {
    Client client = restChallenge(KEX, KeySpec.X25519);
    HttpResponse resp = restService(KEX + "/enroll-cert", kemCsr(client,
        "CN=rest-kemc-rekey.example.org,O=myorg,C=DE", null).getEncoded(), restPost(CT_CSR));
    Assert.assertEquals(200, resp.statusCode());
    C509Cert old = C509Util.parseCert(resp.body());

    Client newClient = restChallenge(KEX, KeySpec.X25519);
    resp = restService(KEX + "/rekey-cert", kemCsr(newClient,
        "CN=rest-kemc-rekey.example.org,O=myorg,C=DE", null).getEncoded(),
        restPost(CT_CSR).parameter("oldcert-serial", old.serialNumber().toString())
            .parameter("ca-sha1", Hex.encode(HashAlgo.SHA1.hash(
                env.ca().c509CaCert().getEncoded()))));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals(newClient.publicKey,
        C509Util.parseCert(resp.body()).subjectPublicKeyInfo());
  }

  @Test
  public void restWrongContentTypeIsRejected() throws Exception {
    Client client = new Client(KeySpec.X25519);
    HttpResponse resp = restService(KEX + "/kemc", client.publicKey.getEncoded(),
        restPost("application/pkix-spki"));
    Assert.assertEquals(415, resp.statusCode());
  }

  @Test
  public void restKemKeyRefInServerKeygenIsRejected() throws Exception {
    Client client = restChallenge(KEX, KeySpec.X25519);
    HttpResponse resp = restService(KEX + "/enroll-serverkeygen", kemCsr(client,
        "CN=rest-kemc-skg.example.org,O=myorg,C=DE", null).getEncoded(), restPost(CT_CSR));
    Assert.assertEquals(400, resp.statusCode());
  }

  /** EST and REST keep their challenges in separate stores. */
  @Test
  public void challengesOfEstAndRestAreSeparate() throws Exception {
    // EST challenge, REST enrollment
    Client client = challenge(KEX, KeySpec.X25519);
    HttpResponse resp = restService(KEX + "/enroll-cert", kemCsr(client,
        "CN=rest-kemc-est.example.org,O=myorg,C=DE", null).getEncoded(), restPost(CT_CSR));
    Assert.assertEquals(400, resp.statusCode());
    Assert.assertEquals(1, env.kemChallenges().size());

    // REST challenge, EST enrollment
    client = restChallenge(KEX, KeySpec.X25519);
    assertBadPop(kemCsr(client, "CN=est-kemc-rest.example.org,O=myorg,C=DE", null));
    Assert.assertEquals(1, env.restKemChallenges().size());
  }

  private static Client restChallenge(String prefix, KeySpec keySpec) throws Exception {
    Client client = new Client(keySpec);
    HttpResponse resp = restService(prefix + "/kemc", client.publicKey.getEncoded(),
        restPost(CT_PUBKEY));
    Assert.assertEquals(keySpec.name(), 200, resp.statusCode());
    Assert.assertEquals("application/c509-kemchall+cbor", resp.contentType());
    Assert.assertFalse("base64", resp.isBase64());
    client.challenge = C509KemChall.parse(resp.body());
    client.secret = decap(client);
    return client;
  }

  private static TestHttpRequest restPost(String contentType) {
    return new TestHttpRequest("POST")
        .header("Authorization", GatewayTestEnv.basicAuth(GatewayTestEnv.USER,
            GatewayTestEnv.PASSWORD))
        .header("Content-Type", contentType);
  }

  private static HttpResponse restService(String path, byte[] body, TestHttpRequest req) {
    return env.restResponder().service(path, body, req, new AuditEvent("test"));
  }

  // ---------------------------------------------------------------- helpers

  private static C509Cert assertEnroll(String prefix, KeySpec keySpec, String cn)
      throws Exception {
    Client client = challenge(prefix, keySpec);
    HttpResponse resp = service(prefix + "/simpleenroll",
        kemCsr(client, "CN=" + cn + ",O=myorg,C=DE", null).getEncoded(), post(CT_CSR));
    Assert.assertEquals(keySpec.name(), 200, resp.statusCode());
    C509Cert cert = C509Util.parseCert(resp.body());
    // the certificate carries the KEM public key, not the key reference
    Assert.assertEquals(keySpec.name(), client.publicKey, cert.subjectPublicKeyInfo());
    return cert;
  }

  /** Requests a KEM challenge and decapsulates the secret. */
  private static Client challenge(String prefix, KeySpec keySpec) throws Exception {
    Client client = new Client(keySpec);
    HttpResponse resp = service(prefix + "/kemc", client.publicKey.getEncoded(),
        post(CT_PUBKEY));
    Assert.assertEquals(keySpec.name(), 200, resp.statusCode());
    client.challenge = C509KemChall.parse(resp.body());
    client.secret = decap(client);
    return client;
  }

  private static byte[] decap(Client client) throws Exception {
    PrivateKeyInfo sk = PrivateKeyInfo.fromPrivateKey(client.keyPair.getPrivate());
    byte[] enc = client.challenge.encapsulation();
    if (client.keySpec.isMlkem()) {
      MlkemPrivateKey mlkemSk = MlkemPrivateKey.fromEncoded(sk.privateKey());
      byte[] skValue = mlkemSk.expandedKey() != null ? mlkemSk.expandedKey() : mlkemSk.seed();
      return KemUtil.decapsulateKey(client.keySpec, skValue, enc);
    }

    DhKem kem = DhKem.ofKeySpec(client.keySpec);
    byte[] pk = KemPop.rawPublicKey(SubjectPublicKeyInfoVariant.ofC509(client.publicKey));
    byte[] skValue;
    if (client.keySpec.isMontgomeryEC()) {
      // CurvePrivateKey: OCTET STRING
      byte[] der = sk.privateKey();
      skValue = Arrays.copyOfRange(der, 2, der.length);
    } else {
      skValue = ECPrivateKey.fromEncoded(sk.privateKey()).bnPrivateKey().toByteArray();
    }
    return kem.decap(enc, skValue, pk);
  }

  private static byte[] nonce() {
    byte[] nonce = new byte[32];
    RND.nextBytes(nonce);
    return nonce;
  }

  /**
   * The CSR with the key reference and the MAC over MAC_Data.
   * @param nonce the PoP nonce, null for a fresh one, empty for none.
   */
  private static C509CertificationRequest kemCsr(Client client, String subject, byte[] nonce,
                                                C509Extension... extensions) throws Exception {
    return kemCsr(client, subject, nonce, ConstSignatureAlgorithm.hmacWithSHA256, extensions);
  }

  private static C509CertificationRequest kemCsr(Client client, String subject, byte[] nonce,
                                                int macAlg, C509Extension... extensions)
      throws Exception {
    if (nonce == null) {
      nonce = nonce();
    }
    List<C509Attribute> attrs = new ArrayList<>(2);
    if (extensions.length != 0) {
      attrs.add(new C509Attribute(ConstAttributeType.extensionRequest,
          new C509ExtensionRequest(C509Extensions.of(extensions))));
    }
    if (nonce.length != 0) {
      attrs.add(new C509Attribute(ConstAttributeType.kemPopNonce, new C509KemPopNonce(nonce)));
    }
    byte[] keyId = client.challenge.keyId();
    C509TBSCertificationRequest body = new C509TBSCertificationRequest(
        C509TBSCertificationRequest.TYPE_NATIVE, macAlg,
        new C509Name(subject),
        new C509BytesSubjectPublicKeyInfo(ConstPublicKeyAlgorithm.kemKeyRef, keyId),
        new C509Attributes(attrs));
    byte[] macNonce = nonce.length == 0 ? nonce() : nonce;
    byte[] tag = KemPop.mac(macAlg == ConstSignatureAlgorithm.ecdsa_with_SHA256
        ? ConstSignatureAlgorithm.hmacWithSHA256 : macAlg, client.secret, KemPop.macData(keyId,
        client.challenge.serverId(), macNonce, client.challenge.encapsulation(),
        body.getEncoded()));
    return new C509CertificationRequest(body, new BytesSignatureValue(tag));
  }

  private static void assertBadPop(C509CertificationRequest csr) {
    HttpResponse resp = service(KEX + "/simpleenroll", csr.getEncoded(), post(CT_CSR));
    Assert.assertEquals(400, resp.statusCode());
  }

  private static TestHttpRequest req(String method) {
    return new TestHttpRequest(method).clientCert(env.estClientCert());
  }

  private static TestHttpRequest post(String contentType) {
    return req("POST").header("Content-Type", contentType);
  }

  private static HttpResponse service(String path, byte[] body, TestHttpRequest req) {
    return responder.service(path, body, req, new AuditEvent("test"));
  }

}
