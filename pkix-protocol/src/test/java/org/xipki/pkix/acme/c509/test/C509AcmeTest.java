// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.Hex;
import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.cbor.CborTaggedObject;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.acme.c509.C509AccountResponse;
import org.xipki.pkix.acme.c509.C509Acme;
import org.xipki.pkix.acme.c509.C509AcmeRequestCwt;
import org.xipki.pkix.acme.c509.C509AuthzResponse;
import org.xipki.pkix.acme.c509.C509ChallengeResponse;
import org.xipki.pkix.acme.c509.C509Directory;
import org.xipki.pkix.acme.c509.C509EabCwt;
import org.xipki.pkix.acme.c509.C509Identifier;
import org.xipki.pkix.acme.c509.C509NewOrderPayload;
import org.xipki.pkix.acme.c509.C509OrderResponse;
import org.xipki.pkix.acme.c509.C509Problem;
import org.xipki.pkix.cose.CoseAlgorithm;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.cose.CoseSign1;
import org.xipki.pkix.cose.CoseUtil;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tests of the COSE structures and the CBOR ACME messages (draft-liao-acme-c509).
 *
 * @author Lijun Liao (xipki)
 */
public class C509AcmeTest {

  private static final String URL = "https://acme.example.com/new-order";

  private static KeyPair ecKeyPair(String curve) throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec(curve));
    return kpg.generateKeyPair();
  }

  private static KeyPair keyPair(String alg) throws Exception {
    if (alg.startsWith("secp")) {
      return ecKeyPair(alg);
    }
    KeyPairGenerator kpg = KeyPairGenerator.getInstance(alg);
    if ("RSA".equals(alg)) {
      kpg.initialize(2048);
    }
    return kpg.generateKeyPair();
  }

  /**
   * RFC 9679, Section 6.
   */
  @Test
  public void testThumbprintRfc9679() throws Exception {
    Map<Long, Object> map = new LinkedHashMap<>();
    map.put(1L, 2L);
    map.put(-1L, 1L);
    map.put(-2L, Hex.decode(
        "65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"));
    map.put(-3L, Hex.decode(
        "1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c"));
    map.put(2L, Hex.decode(
        "496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec"));
    CoseKey key = CoseKey.parse(CborMap.deepSorted(map));
    Assert.assertEquals("496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec",
        Hex.encode(key.thumbprint()));
  }

  @Test
  public void testCoseKeyRoundTrip() throws Exception {
    for (String alg : new String[]{"secp256r1", "secp384r1", "secp521r1",
        "Ed25519", "Ed448", "RSA"}) {
      KeyPair kp = keyPair(alg);
      CoseKey key = CoseKey.ofPublicKey(kp.getPublic());
      CoseKey key2 = CoseKey.parse(CoseUtil.decode(key.getEncoded()));
      Assert.assertTrue(alg, key.sameKey(key2));
      Assert.assertArrayEquals(alg, kp.getPublic().getEncoded(),
          key2.publicKey().getEncoded());
      Assert.assertArrayEquals(alg, key.getEncoded(),
          CoseKey.ofPublicKey(key2.subjectPublicKey()).getEncoded());
    }
  }

  @Test
  public void testCoseKeyRejectsPrivateKey() throws Exception {
    KeyPair kp = keyPair("secp256r1");
    Map<Object, Object> map = new LinkedHashMap<>(CoseKey.ofPublicKey(kp.getPublic()).toCbor());
    map.put(-4L, new byte[32]);
    try {
      CoseKey.parse(CborMap.deepSorted(map));
      Assert.fail("CodecException expected");
    } catch (CodecException ex) {
      // a malformed key, not an unsupported one
      Assert.assertFalse(ex instanceof CoseKey.UnsupportedKeyException);
    }
  }

  @Test
  public void testCoseKeyRejectsCompressedPoint() throws Exception {
    KeyPair kp = keyPair("secp256r1");
    Map<Object, Object> map = new LinkedHashMap<>(CoseKey.ofPublicKey(kp.getPublic()).toCbor());
    map.put(-3L, Boolean.TRUE);
    try {
      CoseKey.parse(CborMap.deepSorted(map));
      Assert.fail("UnsupportedKeyException expected");
    } catch (CoseKey.UnsupportedKeyException ex) {
      // expected, RFC 9679, Section 4.2
    }
  }

  @Test
  public void testSign1() throws Exception {
    Object[][] cases = {{"secp256r1", CoseAlgorithm.ES256}, {"secp384r1", CoseAlgorithm.ES384},
        {"secp521r1", CoseAlgorithm.ES512}, {"Ed25519", CoseAlgorithm.EdDSA},
        {"Ed448", CoseAlgorithm.EdDSA}, {"Ed25519", CoseAlgorithm.Ed25519},
        {"RSA", CoseAlgorithm.PS256}, {"RSA", CoseAlgorithm.RS256}};

    for (Object[] c : cases) {
      String name = c[0] + "/" + c[1];
      KeyPair kp = keyPair((String) c[0]);
      CoseKey pub = CoseKey.ofPublicKey(kp.getPublic());
      CoseAlgorithm alg = (CoseAlgorithm) c[1];

      C509AcmeRequestCwt cwt = C509AcmeRequestCwt.sign(URL, new byte[]{1, 2, 3},
          new C509NewOrderPayload().setIdentifiers(
              List.of(new C509Identifier("dns", "a.example.org"))),
          null, alg, pub, kp.getPrivate());

      C509AcmeRequestCwt parsed = C509AcmeRequestCwt.parse(cwt.getEncoded());
      Assert.assertEquals(name, URL, parsed.aud());
      Assert.assertArrayEquals(name, new byte[]{1, 2, 3}, parsed.nonce());
      Assert.assertTrue(name, parsed.key().sameKey(pub));
      Assert.assertTrue(name, parsed.verify(parsed.key()));
      Assert.assertEquals(alg, parsed.algorithm());
      C509NewOrderPayload order = C509NewOrderPayload.parse(parsed.payloadMap());
      Assert.assertEquals(name, "a.example.org", order.identifiers().get(0).value());

      // tamper the signature
      CoseSign1 s1 = CoseSign1.parse(CoseUtil.decode(parsed.getEncoded()));
      byte[] sig = s1.signature();
      sig[sig.length / 2] ^= 1;
      CborTaggedObject tampered = new CborTaggedObject(18,
          Arrays.asList(s1.protectedBytes(), CborMap.EMPTY, s1.payload(), sig));
      Assert.assertFalse(name, C509AcmeRequestCwt.parse(tampered).verify(pub));

      // another key
      KeyPair kp2 = keyPair((String) c[0]);
      Assert.assertFalse(name, parsed.verify(CoseKey.ofPublicKey(kp2.getPublic())));
    }
  }

  @Test
  public void testRequestCwtKidAndPostAsGet() throws Exception {
    KeyPair kp = keyPair("secp256r1");
    CoseKey pub = CoseKey.ofPublicKey(kp.getPublic());
    String acct = "https://acme.example.com/acct/evOfKhNU60wg";
    C509AcmeRequestCwt cwt = C509AcmeRequestCwt.sign(URL, new byte[12], null, acct,
        CoseAlgorithm.ES256, pub, kp.getPrivate());
    C509AcmeRequestCwt parsed = C509AcmeRequestCwt.parse(cwt.getEncoded());
    Assert.assertEquals(acct, parsed.kidText());
    Assert.assertNull(parsed.key());
    Assert.assertFalse(parsed.payloadPresent());
    Assert.assertTrue(parsed.verify(pub));
  }

  @Test
  public void testInvalidCwt() throws Exception {
    KeyPair kp = keyPair("secp256r1");
    CoseKey pub = CoseKey.ofPublicKey(kp.getPublic());
    CoseSign1 s1 = CoseSign1.parse(CoseUtil.decode(C509AcmeRequestCwt.sign(URL, null, null, null,
        CoseAlgorithm.ES256, pub, kp.getPrivate()).getEncoded()));

    // untagged
    assertInvalid(Arrays.asList(s1.protectedBytes(), CborMap.EMPTY, s1.payload(),
        s1.signature()));
    // wrong tag
    assertInvalid(new CborTaggedObject(17, Arrays.asList(s1.protectedBytes(), CborMap.EMPTY,
        s1.payload(), s1.signature())));
    // non-empty unprotected header
    assertInvalid(new CborTaggedObject(18, Arrays.asList(s1.protectedBytes(),
        Map.of(4L, new byte[1]), s1.payload(), s1.signature())));

    // both kid and kccs
    Map<Long, Object> hdr = new LinkedHashMap<>(
        castMap(CoseUtil.decodeMap(s1.protectedBytes())));
    hdr.put(4L, new byte[]{1});
    assertInvalid(new CborTaggedObject(18, Arrays.asList(CoseUtil.encode(hdr), CborMap.EMPTY,
        s1.payload(), s1.signature())));

    // no aud
    Map<Long, Object> claims = new LinkedHashMap<>();
    claims.put(C509Acme.CLAIM_ACME_NONCE, new byte[]{1});
    assertInvalid(new CborTaggedObject(18, Arrays.asList(s1.protectedBytes(), CborMap.EMPTY,
        CoseUtil.encode(claims), s1.signature())));

    // duplicate map keys: {1: 1, 1: 2}
    try {
      CoseUtil.decode(Hex.decode("a201010102"));
      Assert.fail("CodecException expected");
    } catch (CodecException ex) {
      // expected
    }

    // trailing bytes
    try {
      CoseUtil.decode(Hex.decode("a0a0"));
      Assert.fail("CodecException expected");
    } catch (CodecException ex) {
      // expected
    }
  }

  @SuppressWarnings("unchecked")
  private static Map<Long, Object> castMap(Map<?, ?> map) {
    return (Map<Long, Object>) map;
  }

  private static void assertInvalid(Object cwt) {
    try {
      C509AcmeRequestCwt.parse(CoseUtil.decode(encode(cwt)));
      Assert.fail("CodecException expected");
    } catch (CodecException ex) {
      // expected
    }
  }

  private static byte[] encode(Object obj) {
    try {
      return CoseUtil.encode(obj);
    } catch (CodecException ex) {
      throw new IllegalStateException(ex);
    }
  }

  @Test
  public void testEab() throws Exception {
    KeyPair kp = keyPair("secp256r1");
    CoseKey pub = CoseKey.ofPublicKey(kp.getPublic());
    byte[] macKey = new byte[32];
    Arrays.fill(macKey, (byte) 7);
    C509EabCwt eab = C509EabCwt.create(new byte[]{9}, macKey, CoseAlgorithm.HMAC256,
        "https://acme.example.com/new-account", pub);
    C509EabCwt parsed = C509EabCwt.parse(CoseUtil.decode(encode(eab.toCbor())));
    Assert.assertTrue(parsed.verify(macKey));
    macKey[0] = 0;
    Assert.assertFalse(parsed.verify(macKey));
    Assert.assertTrue(parsed.key().sameKey(pub));
    Assert.assertEquals("https://acme.example.com/new-account", parsed.aud());
  }

  /**
   * The examples of the draft, Appendix "Examples".
   */
  @Test
  public void testDraftExamples() throws Exception {
    C509Directory dir = new C509Directory("https://acme.example.com/new-nonce",
        "https://acme.example.com/new-account", "https://acme.example.com/new-order", null,
        "https://acme.example.com/revoke-cert", "https://acme.example.com/key-change",
        new C509Directory.Meta("https://acme.example.com/tos", null, null, null));
    Assert.assertEquals("{1: \"https://acme.example.com/new-nonce\", "
        + "2: \"https://acme.example.com/new-account\", "
        + "3: \"https://acme.example.com/new-order\", "
        + "5: \"https://acme.example.com/revoke-cert\", "
        + "6: \"https://acme.example.com/key-change\", "
        + "7: {1: \"https://acme.example.com/tos\"}}",
        CborMap.toDiagnostic(CoseUtil.decode(dir.getEncoded())));
    C509Directory dir2 = C509Directory.parse(CoseUtil.decodeMap(dir.getEncoded()));
    Assert.assertEquals("https://acme.example.com/tos", dir2.meta().termsOfService());

    C509AccountResponse acct = new C509AccountResponse().setStatus(C509Acme.STATUS_VALID)
        .setContact(List.of("mailto:cert-admin@example.org"))
        .setOrders("https://acme.example.com/acct/evOfKhNU60wg/orders");
    Assert.assertEquals("{1: 0, 2: [\"mailto:cert-admin@example.org\"], "
        + "5: \"https://acme.example.com/acct/evOfKhNU60wg/orders\"}",
        CborMap.toDiagnostic(CoseUtil.decode(acct.getEncoded())));

    C509OrderResponse order = new C509OrderResponse().setStatus(C509Acme.STATUS_PENDING)
        .setExpires(1767312000L)
        .setIdentifiers(List.of(new C509Identifier("dns", "sensor-17.example.org")))
        .setAuthorizations(List.of("https://acme.example.com/authz/PAniVnsZcis"))
        .setFinalizeUrl("https://acme.example.com/order/TOlocE8rfgo/finalize");
    Assert.assertEquals("{1: 1, 2: 1767312000, 3: [{1: \"dns\", 2: \"sensor-17.example.org\"}], "
        + "7: [\"https://acme.example.com/authz/PAniVnsZcis\"], "
        + "8: \"https://acme.example.com/order/TOlocE8rfgo/finalize\"}",
        CborMap.toDiagnostic(CoseUtil.decode(order.getEncoded())));

    C509AuthzResponse authz = new C509AuthzResponse()
        .setIdentifier(new C509Identifier("dns", "sensor-17.example.org"))
        .setStatus(C509Acme.STATUS_PENDING).setExpires(1767312000L)
        .setChallenges(List.of(new C509ChallengeResponse().setType("http-01")
            .setUrl("https://acme.example.com/chall/prV_B7yEyA4")
            .setStatus(C509Acme.STATUS_PENDING)
            .setToken(Hex.decode("4d9a1fb3c2e5d6087a9b0c1d2e3f4051"))));
    Assert.assertEquals("{1: 1, 2: {1: \"dns\", 2: \"sensor-17.example.org\"}, 3: 1767312000, "
        + "4: [{1: 1, 2: \"http-01\", 3: \"https://acme.example.com/chall/prV_B7yEyA4\", "
        + "6: h'4d9a1fb3c2e5d6087a9b0c1d2e3f4051'}]}",
        CborMap.toDiagnostic(CoseUtil.decode(authz.getEncoded())));
    C509AuthzResponse authz2 = C509AuthzResponse.parse(CoseUtil.decodeMap(authz.getEncoded()));
    Assert.assertEquals("http-01", authz2.challenges().get(0).type());
    Assert.assertArrayEquals(Hex.decode("4d9a1fb3c2e5d6087a9b0c1d2e3f4051"),
        authz2.challenges().get(0).token());

    C509Problem problem = new C509Problem("urn:ietf:params:acme:error:badNonce",
        "Nonce has already been used");
    Assert.assertEquals("{23: {1: \"urn:ietf:params:acme:error:badNonce\"}, "
        + "-2: \"Nonce has already been used\"}",
        CborMap.toDiagnostic(CoseUtil.decode(problem.getEncoded())));
    C509Problem problem2 = C509Problem.parse(CoseUtil.decodeMap(problem.getEncoded()));
    Assert.assertEquals("urn:ietf:params:acme:error:badNonce", problem2.type());
    Assert.assertEquals("Nonce has already been used", problem2.detail());

    Assert.assertEquals(C509Acme.STATUS_DEACTIVATED, C509Acme.statusCode("deactivated"));
    Assert.assertEquals("expired", C509Acme.statusName(C509Acme.STATUS_EXPIRED));
  }

}
