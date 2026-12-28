// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.X509CertificationRequestInfo;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.c509.kem.C509KemChall;
import org.xipki.ca.gateway.est.X509EstResponder;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.asn1.x509.id.XipkiOIDs;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.kem.KemPop;
import org.xipki.pkix.kem.KemPopSigner;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.http.HttpResponse;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.xipki.ca.gateway.test.GatewayTestEnv.PASSWORD;
import static org.xipki.ca.gateway.test.GatewayTestEnv.PROFILE_KEX;
import static org.xipki.ca.gateway.test.GatewayTestEnv.USER;
import static org.xipki.ca.gateway.test.GatewayTestEnv.basicAuth;

/**
 * Integration test of the EST operation kemc for X.509 (draft-ietf-ace-coap-est-oscore): the
 * KEM challenge, and the enrollment with the key reference id-alg-kemKeyRef and the MAC of the
 * PKCS#10 request, against a real CA, see {@link GatewayTestEnv}.
 *
 * @author Lijun Liao (xipki)
 */
public class KemcX509H2Test {

  private static final String CT_PKCS10 = "application/pkcs10";

  private static final String CT_SPKI = "application/pkix-spki";

  private static final String KEX = "/" + PROFILE_KEX;

  private static final SecureRandom RND = new SecureRandom();

  private static GatewayTestEnv env;

  private static X509EstResponder responder;

  /** A client with a KEM or static DH key pair and its KEM challenge. */
  private static final class Client {

    final KeySpec keySpec;

    final KeyPairWithSubjectPublicKeyInfo keyPair;

    final SubjectPublicKeyInfo publicKey;

    C509KemChall challenge;

    byte[] secret;

    Client(KeySpec keySpec) throws Exception {
      this.keySpec = keySpec;
      this.keyPair = KeyUtil.generateX509KeyPair2(keySpec);
      this.publicKey = keyPair.subjectPublicKeyInfo().x509();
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
  public void ucapsListsKemc() {
    HttpResponse resp = service("/ucaps", null, new TestHttpRequest("GET"));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertTrue(new String(resp.body(), StandardCharsets.US_ASCII).contains("kemc\n"));
  }

  @Test
  public void enrollMlkem768() throws Exception {
    assertEnroll(KEX + "/usimpleenroll", KeySpec.MLKEM768, "kemc-x509-mlkem.example.org");
  }

  /** simpleenroll (RFC 7030) answers with a certs-only PKCS#7. */
  @Test
  public void simpleenroll() throws Exception {
    Client client = challenge(KEX, KeySpec.MLKEM768);
    HttpResponse resp = service(KEX + "/simpleenroll", kemCsr(client,
        "CN=kemc-x509-simple.example.org,O=myorg,C=DE", nonce(), SignAlgo.HMAC_SHA256),
        post(CT_PKCS10));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/pkcs7-mime;smime-type=certs-only", resp.contentType());
  }

  @Test
  public void enrollX25519() throws Exception {
    assertEnroll(KEX + "/usimpleenroll", KeySpec.X25519, "kemc-x509-x25519.example.org");
  }

  @Test
  public void enrollP256() throws Exception {
    assertEnroll("/usimpleenroll", KeySpec.P256, "kemc-x509-p256.example.org");
  }

  @Test
  public void reenroll() throws Exception {
    for (String cmd : new String[]{"/simplereenroll", "/usimplereenroll"}) {
      String cn = "kemc-x509-re" + cmd.charAt(1) + ".example.org";
      X509Cert old = assertEnroll(KEX + "/usimpleenroll", KeySpec.X25519, cn);

      // the old certificate is identified by the subject and the subjectAltName
      Extension san = Extension.ofSubjectAlternativeName(false, old.subjectAltNames());
      Client client = challenge(KEX, KeySpec.X25519);
      HttpResponse resp = service(KEX + cmd,
          kemCsr(client, "CN=" + cn + ",O=myorg,C=DE", nonce(), SignAlgo.HMAC_SHA256, san),
          post(CT_PKCS10));
      Assert.assertEquals(cmd, 200, resp.statusCode());
    }
  }

  @Test
  public void challengeFormat() throws Exception {
    Client client = new Client(KeySpec.X25519);
    byte[] request = client.publicKey.getEncoded();
    HttpResponse resp = service(KEX + "/kemc", request, post(CT_SPKI));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals("application/kem-challenge+cbor", resp.contentType());
    Assert.assertTrue("base64", resp.isBase64());

    C509KemChall chall = C509KemChall.parse(resp.body());
    Assert.assertArrayEquals(HashAlgo.SHA256.hash(request), chall.keyId());
    Assert.assertEquals(32, chall.serverId().length);
    Assert.assertEquals(32, chall.encapsulation().length);
    Assert.assertEquals(Long.valueOf(300), chall.lifetime());
  }

  /** Over HTTPS the request body is base64-encoded (RFC 8951), white space is tolerated. */
  @Test
  public void base64Request() throws Exception {
    for (boolean lineBreaks : new boolean[]{false, true}) {
      Client client = new Client(KeySpec.MLKEM768);
      HttpResponse resp = service(KEX + "/kemc",
          Base64.encodeToByte(client.publicKey.getEncoded(), lineBreaks), post(CT_SPKI));
      Assert.assertEquals("line breaks: " + lineBreaks, 200, resp.statusCode());
      client.challenge = C509KemChall.parse(resp.body());
      client.secret = decap(client);

      byte[] csr = kemCsr(client, "CN=kemc-x509-b64.example.org,O=myorg,C=DE", nonce(),
          SignAlgo.HMAC_SHA256);
      resp = service(KEX + "/usimpleenroll", Base64.encodeToByte(csr, lineBreaks),
          post(CT_PKCS10));
      Assert.assertEquals("line breaks: " + lineBreaks, 200, resp.statusCode());
    }
  }

  @Test
  public void macAlgorithms() throws Exception {
    for (SignAlgo mac : new SignAlgo[]{SignAlgo.HMAC_SHA384, SignAlgo.HMAC_SHA512}) {
      Client client = challenge(KEX, KeySpec.X25519);
      HttpResponse resp = service(KEX + "/usimpleenroll",
          kemCsr(client, "CN=kemc-x509-" + mac.name().toLowerCase().replace('_', '-')
              + ".example.org,O=myorg,C=DE", nonce(), mac), post(CT_PKCS10));
      Assert.assertEquals(mac.name(), 200, resp.statusCode());
    }
  }

  // ----- rejected requests -----

  @Test
  public void getIsNotAllowed() {
    HttpResponse resp = service(KEX + "/kemc", null, new TestHttpRequest("GET")
        .header("Authorization", basicAuth(USER, PASSWORD)));
    Assert.assertEquals(405, resp.statusCode());
  }

  @Test
  public void wrongContentTypeIsRejected() throws Exception {
    Client client = new Client(KeySpec.X25519);
    Assert.assertEquals(415, service(KEX + "/kemc", client.publicKey.getEncoded(),
        post("application/cose-c509-pubkey+cbor")).statusCode());
  }

  @Test
  public void signatureKeyIsBadRequest() throws Exception {
    for (KeySpec keySpec : new KeySpec[]{KeySpec.RSA2048, KeySpec.ED25519}) {
      Client client = new Client(keySpec);
      Assert.assertEquals(keySpec.name(), 400, service(KEX + "/kemc",
          client.publicKey.getEncoded(), post(CT_SPKI)).statusCode());
    }
  }

  @Test
  public void invalidKeyIsBadRequest() throws Exception {
    Assert.assertEquals(400, service(KEX + "/kemc", new byte[]{0x30, 0x03, 0x02, 0x01, 0x01},
        post(CT_SPKI)).statusCode());

    // ML-KEM-768 key failing the modulus check of FIPS 203
    Client client = new Client(KeySpec.MLKEM768);
    byte[] ek = client.publicKey.subjectPublicKey();
    ek[0] = (byte) 0xFF;
    ek[1] |= 0x0F;
    SubjectPublicKeyInfo bad = new SubjectPublicKeyInfo(client.publicKey.getAlgorithm(), ek);
    Assert.assertEquals(400, service(KEX + "/kemc", bad.getEncoded(), post(CT_SPKI))
        .statusCode());
  }

  @Test
  public void tooManyChallenges() throws Exception {
    for (int i = 0; i < GatewayTestEnv.MAX_KEM_CHALLENGES; i++) {
      challenge(KEX, KeySpec.X25519);
    }
    Client client = new Client(KeySpec.X25519);
    Assert.assertEquals(429, service(KEX + "/kemc", client.publicKey.getEncoded(),
        post(CT_SPKI)).statusCode());
  }

  @Test
  public void wrongMacIsRejectedAndUsesUpTheChallenge() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    byte[] secret = client.secret;
    client.secret = new byte[32];
    String subject = "CN=kemc-x509-wrongmac.example.org,O=myorg,C=DE";
    Assert.assertEquals(400, service(KEX + "/usimpleenroll",
        kemCsr(client, subject, nonce(), SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());

    // the challenge is deleted, also with the correct MAC
    client.secret = secret;
    Assert.assertEquals(400, service(KEX + "/usimpleenroll",
        kemCsr(client, subject, nonce(), SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());
  }

  @Test
  public void reusedChallengeIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    Assert.assertEquals(200, service(KEX + "/usimpleenroll",
        kemCsr(client, "CN=kemc-x509-reuse.example.org,O=myorg,C=DE", nonce(),
            SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());
    Assert.assertEquals(400, service(KEX + "/usimpleenroll",
        kemCsr(client, "CN=kemc-x509-reuse2.example.org,O=myorg,C=DE", nonce(),
            SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());
  }

  @Test
  public void expiredChallengeIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    env.clock().advance(Duration.ofMinutes(6));
    Assert.assertEquals(400, service(KEX + "/usimpleenroll",
        kemCsr(client, "CN=kemc-x509-expired.example.org,O=myorg,C=DE", nonce(),
            SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());
  }

  @Test
  public void invalidNonceIsRejected() throws Exception {
    for (byte[] nonce : new byte[][]{null, new byte[31]}) {
      Client client = challenge(KEX, KeySpec.X25519);
      Assert.assertEquals(400, service(KEX + "/usimpleenroll",
          kemCsr(client, "CN=kemc-x509-nonce.example.org,O=myorg,C=DE", nonce,
              SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());
    }
  }

  /** HMAC-SHA1 and signature algorithms are not accepted as MAC algorithm. */
  @Test
  public void unsupportedMacIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    Assert.assertEquals(400, service(KEX + "/usimpleenroll",
        kemCsr(client, "CN=kemc-x509-sha1.example.org,O=myorg,C=DE", nonce(),
            SignAlgo.HMAC_SHA1), post(CT_PKCS10)).statusCode());

    // the MAC with the AlgorithmIdentifier of a signature algorithm
    client = challenge(KEX, KeySpec.X25519);
    X509CertificationRequest csr = X509CertificationRequest.fromEncoded(
        kemCsr(client, "CN=kemc-x509-ecdsa.example.org,O=myorg,C=DE", nonce(),
            SignAlgo.HMAC_SHA256));
    byte[] other = new X509CertificationRequest(csr.getCertificationRequestInfo(),
        SignAlgo.ECDSA_SHA256.algorithmIdentifier(), csr.signature()).getEncoded();
    Assert.assertEquals(400, service(KEX + "/usimpleenroll", other, post(CT_PKCS10))
        .statusCode());
  }

  @Test
  public void unknownKeyIdIsRejected() throws Exception {
    Client client = challenge(KEX, KeySpec.X25519);
    byte[] keyId = new byte[32];
    RND.nextBytes(keyId);
    client.challenge = new C509KemChall(keyId, client.challenge.serverId(),
        client.challenge.encapsulation(), null);
    Assert.assertEquals(400, service(KEX + "/usimpleenroll",
        kemCsr(client, "CN=kemc-x509-unknown.example.org,O=myorg,C=DE", nonce(),
            SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());
  }

  /**
   * A challenge for a C509 public key cannot be used by a PKCS#10 request. Each format has its
   * own store, this checks the additional check of the format of the challenge.
   */
  @Test
  public void c509ChallengeIsRejected() throws Exception {
    Client client = new Client(KeySpec.X25519);
    C509SubjectPublicKeyInfo c509Key =
        C509SubjectPublicKeyInfo.fromSubjectPublicKeyInfo(client.publicKey);
    byte[] request = c509Key.getEncoded();
    byte[] keyId = HashAlgo.SHA256.hash(request);
    byte[] secret = new byte[32];
    // the name of the password requestor
    env.kemChallenges().put("user-" + USER, keyId, request,
        SubjectPublicKeyInfoVariant.ofC509(c509Key), new byte[32], secret);
    client.challenge = new C509KemChall(keyId, env.kemChallenges().serverId(), new byte[32],
        null);
    client.secret = secret;
    Assert.assertEquals(400, service(KEX + "/usimpleenroll",
        kemCsr(client, "CN=kemc-x509-c509.example.org,O=myorg,C=DE", nonce(),
            SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());
    Assert.assertEquals(0, env.kemChallenges().size());
  }

  @Test
  public void kemKeyRefInServerkeygenIsRejected() throws Exception {
    for (String cmd : new String[]{"/serverkeygen", "/userverkeygen"}) {
      Client client = challenge(KEX, KeySpec.X25519);
      Assert.assertEquals(cmd, 400, service(KEX + cmd,
          kemCsr(client, "CN=kemc-x509-skg.example.org,O=myorg,C=DE", nonce(),
              SignAlgo.HMAC_SHA256), post(CT_PKCS10)).statusCode());
    }
  }

  // ----- REST (/rest/) -----

  @Test
  public void restEnroll() throws Exception {
    for (KeySpec keySpec : new KeySpec[]{KeySpec.MLKEM768, KeySpec.X25519, KeySpec.P256}) {
      // the profile kex is for X25519 and ML-KEM keys, the default profile for EC keys
      String prefix = keySpec == KeySpec.P256 ? "" : KEX;
      Client client = restChallenge(prefix, keySpec);
      HttpResponse resp = restService(prefix + "/enroll-cert", kemCsr(client,
          "CN=rest-kemc-x509-" + keySpec.name().toLowerCase() + ".example.org,O=myorg,C=DE",
          nonce(), SignAlgo.HMAC_SHA256), post(CT_PKCS10));
      Assert.assertEquals(keySpec.name(), 200, resp.statusCode());
      Assert.assertEquals("application/pkix-cert", resp.contentType());
      Assert.assertEquals(keySpec.name(), client.publicKey,
          X509Util.parseCert(resp.body()).subjectPublicKeyInfo());
    }
  }

  @Test
  public void restRekey() throws Exception {
    Client client = restChallenge(KEX, KeySpec.X25519);
    HttpResponse resp = restService(KEX + "/enroll-cert", kemCsr(client,
        "CN=rest-kemc-x509-rekey.example.org,O=myorg,C=DE", nonce(), SignAlgo.HMAC_SHA256),
        post(CT_PKCS10));
    Assert.assertEquals(200, resp.statusCode());
    X509Cert old = X509Util.parseCert(resp.body());

    Client newClient = restChallenge(KEX, KeySpec.X25519);
    resp = restService(KEX + "/rekey-cert", kemCsr(newClient,
        "CN=rest-kemc-x509-rekey.example.org,O=myorg,C=DE", nonce(), SignAlgo.HMAC_SHA384),
        post(CT_PKCS10).parameter("oldcert-serial", old.serialNumber().toString())
            .parameter("ca-sha1", Hex.encode(HashAlgo.SHA1.hash(env.ca().caCert().getEncoded()))));
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals(newClient.publicKey,
        X509Util.parseCert(resp.body()).subjectPublicKeyInfo());
  }

  @Test
  public void restWrongContentTypeIsRejected() throws Exception {
    Client client = new Client(KeySpec.X25519);
    Assert.assertEquals(415, restService(KEX + "/kemc", client.publicKey.getEncoded(),
        post("application/cose-c509-pubkey+cbor")).statusCode());
  }

  @Test
  public void restKemKeyRefInServerKeygenIsRejected() throws Exception {
    Client client = restChallenge(KEX, KeySpec.X25519);
    Assert.assertEquals(400, restService(KEX + "/enroll-serverkeygen", kemCsr(client,
        "CN=rest-kemc-x509-skg.example.org,O=myorg,C=DE", nonce(), SignAlgo.HMAC_SHA256),
        post(CT_PKCS10)).statusCode());
  }

  /** EST and REST keep their challenges in separate stores. */
  @Test
  public void challengesOfEstAndRestAreSeparate() throws Exception {
    // EST challenge, REST enrollment
    Client client = challenge(KEX, KeySpec.X25519);
    Assert.assertEquals(400, restService(KEX + "/enroll-cert", kemCsr(client,
        "CN=rest-kemc-x509-est.example.org,O=myorg,C=DE", nonce(), SignAlgo.HMAC_SHA256),
        post(CT_PKCS10)).statusCode());
    Assert.assertEquals(1, env.kemChallenges().size());

    // REST challenge, EST enrollment
    client = restChallenge(KEX, KeySpec.X25519);
    Assert.assertEquals(400, service(KEX + "/usimpleenroll", kemCsr(client,
        "CN=est-kemc-x509-rest.example.org,O=myorg,C=DE", nonce(), SignAlgo.HMAC_SHA256),
        post(CT_PKCS10)).statusCode());
    Assert.assertEquals(1, env.restKemChallenges().size());
  }

  private static Client restChallenge(String prefix, KeySpec keySpec) throws Exception {
    Client client = new Client(keySpec);
    HttpResponse resp = restService(prefix + "/kemc", client.publicKey.getEncoded(),
        post(CT_SPKI));
    Assert.assertEquals(keySpec.name(), 200, resp.statusCode());
    Assert.assertEquals("application/kem-challenge+cbor", resp.contentType());
    Assert.assertFalse("base64", resp.isBase64());
    client.challenge = C509KemChall.parse(resp.body());
    client.secret = decap(client);
    return client;
  }

  private static HttpResponse restService(String path, byte[] body, TestHttpRequest req) {
    return env.restResponder().service(path, body, req, new AuditEvent("test"));
  }

  // ----- helpers -----

  private static X509Cert assertEnroll(String path, KeySpec keySpec, String cn)
      throws Exception {
    String prefix = path.substring(0, path.lastIndexOf('/'));
    Client client = challenge(prefix, keySpec);
    HttpResponse resp = service(path, kemCsr(client, "CN=" + cn + ",O=myorg,C=DE", nonce(),
        SignAlgo.HMAC_SHA256), post(CT_PKCS10));
    Assert.assertEquals(keySpec.name(), 200, resp.statusCode());

    X509Cert cert = X509Util.parseCert(resp.body());
    // the certificate carries the KEM public key, not the key reference
    Assert.assertEquals(keySpec.name(), client.publicKey, cert.subjectPublicKeyInfo());
    return cert;
  }

  private static Client challenge(String prefix, KeySpec keySpec) throws Exception {
    Client client = new Client(keySpec);
    HttpResponse resp = service(prefix + "/kemc", client.publicKey.getEncoded(),
        post(CT_SPKI));
    Assert.assertEquals(keySpec.name(), 200, resp.statusCode());
    client.challenge = C509KemChall.parse(resp.body());
    client.secret = decap(client);
    return client;
  }

  private static byte[] decap(Client client) throws Exception {
    return KemPop.decapsulate(client.keySpec,
        PrivateKeyInfo.fromPrivateKey(client.keyPair.keypair().getPrivate()),
        SubjectPublicKeyInfoVariant.ofX509(client.publicKey),
        client.challenge.encapsulation());
  }

  private static byte[] nonce() {
    byte[] nonce = new byte[32];
    RND.nextBytes(nonce);
    return nonce;
  }

  /**
   * The PKCS#10 request with the key reference, the PoP nonce (if not null) and the MAC.
   */
  private static byte[] kemCsr(Client client, String subject, byte[] nonce, SignAlgo mac,
                               Extension... extensions) throws Exception {
    List<Attribute> attrs = new ArrayList<>(2);
    if (extensions.length != 0) {
      attrs.add(Attribute.ofExtensionRequest(new Extensions(extensions)));
    }
    if (nonce != null) {
      attrs.add(Attribute.createNoParse(AttributeOIDs.id_cmc_senderNonce,
          new Asn1OctetString(nonce)));
    }

    C509KemChall chall = client.challenge;
    SubjectPublicKeyInfo keyRef = new SubjectPublicKeyInfo(
        new AlgorithmIdentifier(XipkiOIDs.id_alg_kemKeyRef), chall.keyId());
    X509CertificationRequestInfo info = new X509CertificationRequestInfo(new X500Name(subject),
        keyRef, new Attribute.Set0(attrs));

    // MAC_Data needs a nonce of 32 bytes, also if the CSR has none or an invalid one
    byte[] macNonce = (nonce == null || nonce.length != 32) ? nonce() : nonce;
    KemPopSigner signer = new KemPopSigner(mac, chall.keyId(), chall.serverId(), macNonce,
        chall.encapsulation(), client.secret);
    try {
      return new X509CertificationRequest(info, signer.x509Algorithm(),
          signer.atomicX509Sign(info.getEncoded())).getEncoded();
    } finally {
      signer.destroy();
    }
  }

  private static TestHttpRequest post(String contentType) {
    return new TestHttpRequest("POST")
        .header("Authorization", basicAuth(USER, PASSWORD))
        .header("Content-Type", contentType);
  }

  private static HttpResponse service(String path, byte[] body, TestHttpRequest req) {
    return responder.service(path, body, req, new AuditEvent("test"));
  }

}
