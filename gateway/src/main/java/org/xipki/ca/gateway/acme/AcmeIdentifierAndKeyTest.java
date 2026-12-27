// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.codec.asn1.Asn1Null;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.c509.C509BytesSubjectPublicKey;
import org.xipki.codec.c509.C509RSASubjectPublicKey;
import org.xipki.codec.c509.id.ConstPublicKeyAlgorithm;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Tests the DNS identifier validation and the key matching of {@link AcmeUtils}.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeIdentifierAndKeyTest {

  private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

  private static KeyPair ecKey;

  private static KeyPair ecKey2;

  private static KeyPair rsaKey;

  @BeforeClass
  public static void init() throws Exception {
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp256r1"));
    ecKey = ecGen.generateKeyPair();
    ecKey2 = ecGen.generateKeyPair();
    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(2048);
    rsaKey = rsaGen.generateKeyPair();
  }

  // ---------------- DNS identifiers ----------------

  @Test
  public void validDnsIdentifiers() throws Exception {
    String[][] cases = {
        {"example.com", "example.com"},
        {"Example.COM", "example.com"},
        {"  a.example.com ", "a.example.com"},
        {"*.example.com", "*.example.com"},
        {"a-b.c1.example.com", "a-b.c1.example.com"},
        {"bücher.example", "xn--bcher-kva.example"},
        {"xn--bcher-kva.example", "xn--bcher-kva.example"},
    };
    for (String[] c : cases) {
      Assert.assertEquals(c[0], c[1], AcmeUtils.normalizeAndValidateDnsIdentifier(c[0]));
    }
  }

  @Test
  public void invalidDnsIdentifiersRejected() {
    String longLabel = "a".repeat(64);
    String longName = ("a".repeat(60) + ".").repeat(4) + "example.com";
    String[] invalid = {
        null, "", " ", "*.", "example.com.", "example", "*.com",
        "localhost", "a.localhost", "LOCALHOST",
        "1.2.3.4", "[::1]", "::1", "2001:db8::1",
        "-a.example.com", "a-.example.com", "a_b.example.com", "a..example.com",
        "a b.example.com", "*.*.example.com", "a.*.example.com", "a/b.example.com",
        longLabel + ".example.com", longName,
    };
    for (String id : invalid) {
      try {
        String r = AcmeUtils.normalizeAndValidateDnsIdentifier(id);
        Assert.fail("'" + id + "' accepted as " + r);
      } catch (AcmeProtocolException ex) {
        // expected
      }
    }
  }

  @Test
  public void dnsIdentifierIndependentOfDefaultLocale() throws Exception {
    Locale saved = Locale.getDefault();
    try {
      // in Turkish, the lower case of 'I' is the dotless 'ı'
      Locale.setDefault(Locale.forLanguageTag("tr-TR"));
      Assert.assertEquals("wiki.example.com",
          AcmeUtils.normalizeAndValidateDnsIdentifier("WIKI.EXAMPLE.COM"));
    } finally {
      Locale.setDefault(saved);
    }
  }

  // ---------------- keys ----------------

  @Test
  public void matchX509Key() throws Exception {
    Map<String, String> ecJwk = ecJwk((ECPublicKey) ecKey.getPublic());
    Map<String, String> rsaJwk = rsaJwk((RSAPublicKey) rsaKey.getPublic());
    SubjectPublicKeyInfo ecSpki = SubjectPublicKeyInfo.fromPublicKey(ecKey.getPublic());
    SubjectPublicKeyInfo ec2Spki = SubjectPublicKeyInfo.fromPublicKey(ecKey2.getPublic());
    SubjectPublicKeyInfo rsaSpki = SubjectPublicKeyInfo.fromPublicKey(rsaKey.getPublic());

    Assert.assertTrue(AcmeUtils.matchKey(ecJwk, ecSpki));
    Assert.assertFalse(AcmeUtils.matchKey(ecJwk, ec2Spki));
    Assert.assertFalse(AcmeUtils.matchKey(ecJwk, rsaSpki));
    Assert.assertTrue(AcmeUtils.matchKey(rsaJwk, rsaSpki));
    Assert.assertFalse(AcmeUtils.matchKey(rsaJwk, ecSpki));

    // another curve in the JWK
    Map<String, String> p384 = new HashMap<>(ecJwk);
    p384.put("crv", "P-384");
    Assert.assertFalse(AcmeUtils.matchKey(p384, ecSpki));
  }

  @Test
  public void matchX509KeyWithUnusualKeysDoesNotThrowRuntimeException() throws Exception {
    Map<String, String> ecJwk = ecJwk((ECPublicKey) ecKey.getPublic());
    byte[] point = SubjectPublicKeyInfo.fromPublicKey(ecKey.getPublic()).subjectPublicKey();
    Asn1Oid ecPublicKey = new Asn1Oid("1.2.840.10045.2.1");

    // EC key from a certificate (of the revocation request) without or with NULL parameters
    SubjectPublicKeyInfo[] keys = {
        new SubjectPublicKeyInfo(new AlgorithmIdentifier(ecPublicKey), point),
        new SubjectPublicKeyInfo(new AlgorithmIdentifier(ecPublicKey, Asn1Null.INSTANCE), point),
    };
    for (SubjectPublicKeyInfo key : keys) {
      try {
        Assert.assertFalse(AcmeUtils.matchKey(ecJwk, key));
      } catch (InvalidKeySpecException ex) {
        // also fine
      } catch (RuntimeException ex) {
        throw new AssertionError("rejected with " + ex
            + " instead of false or an InvalidKeySpecException", ex);
      }
    }

    // unsupported kty
    Map<String, String> okp = new HashMap<>();
    okp.put("kty", "OKP");
    okp.put("crv", "Ed25519");
    okp.put("x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
    try {
      AcmeUtils.matchKey(okp, SubjectPublicKeyInfo.fromPublicKey(ecKey.getPublic()));
    } catch (InvalidKeySpecException ex) {
      // expected
    } catch (RuntimeException ex) {
      throw new AssertionError("kty OKP: rejected with " + ex
          + " instead of an InvalidKeySpecException", ex);
    }
  }

  @Test
  public void matchC509Key() throws Exception {
    Map<String, String> ecJwk = ecJwk((ECPublicKey) ecKey.getPublic());
    byte[] point = SubjectPublicKeyInfo.fromPublicKey(ecKey.getPublic()).subjectPublicKey();
    byte[] point2 = SubjectPublicKeyInfo.fromPublicKey(ecKey2.getPublic()).subjectPublicKey();

    Assert.assertTrue("same EC key", AcmeUtils.matchKey(ecJwk,
        new C509BytesSubjectPublicKey(ConstPublicKeyAlgorithm.ec_secp256r1, point)));
    Assert.assertFalse("other EC key", AcmeUtils.matchKey(ecJwk,
        new C509BytesSubjectPublicKey(ConstPublicKeyAlgorithm.ec_secp256r1, point2)));

    RSAPublicKey rsa = (RSAPublicKey) rsaKey.getPublic();
    Assert.assertTrue("same RSA key", AcmeUtils.matchKey(rsaJwk(rsa),
        new C509RSASubjectPublicKey(rsa.getModulus(), rsa.getPublicExponent())));
    Assert.assertFalse("RSA JWK, EC key", AcmeUtils.matchKey(rsaJwk(rsa),
        new C509BytesSubjectPublicKey(ConstPublicKeyAlgorithm.ec_secp256r1, point)));
  }

  @Test
  public void jwkPublicKey() throws Exception {
    RSAPublicKey rsa = (RSAPublicKey) rsaKey.getPublic();
    Assert.assertEquals(rsa, AcmeUtils.jwkPublicKey(rsaJwk(rsa)));
    Assert.assertEquals(ecKey.getPublic(),
        AcmeUtils.jwkPublicKey(ecJwk((ECPublicKey) ecKey.getPublic())));

    // x with a leading zero byte
    Map<String, String> ecJwk = ecJwk((ECPublicKey) ecKey.getPublic());
    byte[] x = Base64.getUrlDecoder().decode(ecJwk.get("x"));
    byte[] x0 = new byte[x.length + 1];
    System.arraycopy(x, 0, x0, 1, x.length);
    ecJwk.put("x", B64.encodeToString(x0));
    Assert.assertEquals(ecKey.getPublic(), AcmeUtils.jwkPublicKey(ecJwk));
    // x too large
    x0[0] = 1;
    ecJwk.put("x", B64.encodeToString(x0));
    Assert.assertThrows(InvalidKeySpecException.class, () -> AcmeUtils.jwkPublicKey(ecJwk));

    Map<String, String> noN = rsaJwk(rsa);
    noN.remove("n");
    Assert.assertThrows(InvalidKeySpecException.class, () -> AcmeUtils.jwkPublicKey(noN));
    Map<String, String> lowercaseKty = rsaJwk(rsa);
    lowercaseKty.put("kty", "rsa");
    Assert.assertThrows(InvalidKeySpecException.class,
        () -> AcmeUtils.jwkPublicKey(lowercaseKty));
  }

  @Test
  public void timestampAndLabel() throws Exception {
    Assert.assertEquals(Instant.parse("2026-01-02T03:04:05Z"),
        AcmeUtils.parseTimestamp("2026-01-02T03:04:05Z"));
    Assert.assertEquals(Instant.parse("2026-01-02T01:04:05Z"),
        AcmeUtils.parseTimestamp("2026-01-02T03:04:05+02:00"));
    Assert.assertThrows(AcmeProtocolException.class, () -> AcmeUtils.parseTimestamp("2026-01-02"));
    // 8 bytes little-endian, base64url without padding
    Assert.assertEquals("AQAAAAAAAAA", AcmeUtils.toBase64(1L));
  }

  // ---------------- helpers ----------------

  private static Map<String, String> ecJwk(ECPublicKey key) {
    Map<String, String> jwk = new HashMap<>();
    jwk.put("kty", "EC");
    jwk.put("crv", "P-256");
    jwk.put("x", B64.encodeToString(fixed(key.getW().getAffineX(), 32)));
    jwk.put("y", B64.encodeToString(fixed(key.getW().getAffineY(), 32)));
    return jwk;
  }

  private static Map<String, String> rsaJwk(RSAPublicKey key) {
    Map<String, String> jwk = new HashMap<>();
    jwk.put("kty", "RSA");
    jwk.put("n", B64.encodeToString(unsigned(key.getModulus())));
    jwk.put("e", B64.encodeToString(unsigned(key.getPublicExponent())));
    return jwk;
  }

  private static byte[] unsigned(BigInteger bn) {
    byte[] b = bn.toByteArray();
    return b[0] == 0 ? java.util.Arrays.copyOfRange(b, 1, b.length) : b;
  }

  private static byte[] fixed(BigInteger bn, int len) {
    byte[] b = unsigned(bn);
    byte[] res = new byte[len];
    System.arraycopy(b, 0, res, len - b.length, b.length);
    return res;
  }

}
