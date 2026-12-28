// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.auth.Requestor;
import org.xipki.pkix.auth.Requestor.Permission;
import org.xipki.pkix.auth.Requestor.Protocol;
import org.xipki.pkix.auth.SimpleRequestorAuthenticator;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.util.password.OBFPasswordService;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

/**
 * Tests {@link SimpleRequestorAuthenticator}: the lookup of the requestors by user, key ID and
 * certificate for each protocol, the password check, the permissions and the CA/profile
 * restrictions, and the rejection of invalid configurations.
 *
 * @author Lijun Liao (xipki)
 */
public class SimpleRequestorAuthenticatorTest {

  private static byte[] cert1;

  private static byte[] cert2;

  private static SimpleRequestorAuthenticator auth;

  @BeforeClass
  public static void init() throws Exception {
    cert1 = selfSigned("CN=client1");
    cert2 = selfSigned("CN=client2");

    Path dir = Files.createTempDirectory("xipki-requestors-");
    // cert1 is referenced as file relative to the basedir, cert2 as binary
    Files.write(dir.resolve("client1.der"), cert1);

    String conf = "{\n"
        + "  \"passwords\": [\n"
        + "    {\"user\": \"user1\", \"password\": \"pwd1\", \"protocols\": [\"CMP\", \"est\"],\n"
        + "     \"permissions\": [\"ENROLL_CERT\", \"revoke-cert\"],\n"
        + "     \"caProfiles\": [{\"ca\": \"ca1\", \"profiles\": [\"tls\", \"smime\"]}]},\n"
        + "    {\"user\": \"user2\", \"password\": \""
        + OBFPasswordService.obfuscate("pwd2") + "\", \"protocols\": [\"ALL\"],\n"
        + "     \"permissions\": [\"ALL\"],\n"
        + "     \"caProfiles\": [{\"ca\": \"ALL\", \"profiles\": [\"ALL\"]}]}\n"
        + "  ],\n"
        + "  \"certs\": [\n"
        + "    {\"cert\": {\"file\": \"client1.der\"}, \"protocols\": [\"REST\"],\n"
        + "     \"permissions\": [\"GEN_KEYPAIR\"],\n"
        + "     \"caProfiles\": [{\"ca\": \"ca2\", \"profiles\": [\"ALL\"]}]},\n"
        + "    {\"cert\": {\"binary\": \"" + Base64.encodeToString(cert2) + "\"},\n"
        + "     \"protocols\": [\"ALL\"], \"permissions\": [\"ALL\"],\n"
        + "     \"caProfiles\": [{\"ca\": \"ALL\", \"profiles\": [\"tls\"]}],\n"
        + "     \"revokeCas\": [\"ca1\", \"CA3\"]}\n"
        + "  ]\n"
        + "}";
    Files.writeString(dir.resolve("requestors.json"), conf);

    auth = new SimpleRequestorAuthenticator();
    auth.init("requestors.json", dir.toString());
  }

  // ---------------- password requestors ----------------

  @Test
  public void passwordRequestorLookup() {
    Assert.assertNotNull(auth.getPasswordRequestorByUser(Protocol.CMP, "user1"));
    Assert.assertNotNull(auth.getPasswordRequestorByUser(Protocol.EST, "user1"));
    // protocol not allowed for user1
    Assert.assertNull(auth.getPasswordRequestorByUser(Protocol.SCEP, "user1"));
    Assert.assertNull(auth.getPasswordRequestorByUser(Protocol.REST, "user1"));
    // ALL protocols
    for (Protocol p : Protocol.values()) {
      Assert.assertNotNull(p.name(), auth.getPasswordRequestorByUser(p, "user2"));
    }
    // unknown user, user names are case-sensitive
    Assert.assertNull(auth.getPasswordRequestorByUser(Protocol.CMP, "user3"));
    Assert.assertNull(auth.getPasswordRequestorByUser(Protocol.CMP, "USER1"));
    Assert.assertNull(auth.getPasswordRequestorByUser(Protocol.CMP, null));

    Assert.assertEquals("user-user1",
        auth.getPasswordRequestorByUser(Protocol.CMP, "user1").name());
  }

  @Test
  public void passwordCheck() {
    Requestor.PasswordRequestor r1 = auth.getPasswordRequestorByUser(Protocol.CMP, "user1");
    Assert.assertTrue(r1.authenticate("pwd1".toCharArray()));
    Assert.assertTrue(r1.authenticate("pwd1".getBytes(StandardCharsets.UTF_8)));

    String[] wrong = {"pwd2", "pwd", "pwd1x", "PWD1", "", "pwd1\0"};
    for (String w : wrong) {
      Assert.assertFalse("char[] '" + w + "'", r1.authenticate(w.toCharArray()));
      Assert.assertFalse("byte[] '" + w + "'", r1.authenticate(w.getBytes(StandardCharsets.UTF_8)));
    }
    Assert.assertFalse(r1.authenticate((char[]) null));
    Assert.assertFalse(r1.authenticate((byte[]) null));

    // the obfuscated password is resolved
    Requestor.PasswordRequestor r2 = auth.getPasswordRequestorByUser(Protocol.CMP, "user2");
    Assert.assertTrue(r2.authenticate("pwd2".toCharArray()));
    Assert.assertFalse(r2.authenticate(OBFPasswordService.obfuscate("pwd2").toCharArray()));
  }

  @Test
  public void passwordRequestorByKeyId() {
    byte[] keyId = "user1".getBytes(StandardCharsets.UTF_8);
    Requestor.SimplePasswordRequestor r = auth.getSimplePasswordRequestorByKeyId(
        Protocol.CMP, keyId);
    Assert.assertNotNull(r);
    Assert.assertArrayEquals(keyId, r.keyId());
    Assert.assertArrayEquals("pwd1".toCharArray(), r.password());

    Assert.assertNull(auth.getSimplePasswordRequestorByKeyId(Protocol.SCEP, keyId));
    Assert.assertNull(auth.getSimplePasswordRequestorByKeyId(Protocol.CMP,
        "user".getBytes(StandardCharsets.UTF_8)));
    Assert.assertNull(auth.getSimplePasswordRequestorByKeyId(Protocol.CMP, null));
  }

  @Test
  public void permissionsAndProfiles() {
    Requestor r1 = auth.getPasswordRequestorByUser(Protocol.CMP, "user1");
    Assert.assertTrue(r1.isPermitted(Permission.ENROLL_CERT));
    // "revoke-cert" in the configuration
    Assert.assertTrue(r1.isPermitted(Permission.REVOKE_CERT));
    Assert.assertFalse(r1.isPermitted(Permission.GEN_KEYPAIR));
    Assert.assertFalse(r1.isPermitted(Permission.UNSUSPEND_CERT));

    // CA and profile names are case-insensitive
    Assert.assertTrue(r1.isCertprofilePermitted("ca1", "tls"));
    Assert.assertTrue(r1.isCertprofilePermitted("CA1", "SMIME"));
    Assert.assertFalse(r1.isCertprofilePermitted("ca1", "other"));
    Assert.assertFalse(r1.isCertprofilePermitted("ca2", "tls"));
    // only some profiles are permitted
    Assert.assertFalse(r1.isAllCertprofilesPermitted("ca1"));

    Requestor r2 = auth.getPasswordRequestorByUser(Protocol.CMP, "user2");
    for (Permission p : Permission.values()) {
      Assert.assertTrue(p.name(), r2.isPermitted(p));
    }
    Assert.assertTrue(r2.isCertprofilePermitted("anyCa", "anyProfile"));
    Assert.assertTrue(r2.isAllCertprofilesPermitted("anyCa"));
  }

  // ---------------- certificate requestors ----------------

  @Test
  public void certRequestors() throws Exception {
    X509Cert c1 = new X509Cert(null, cert1);
    X509Cert c2 = new X509Cert(null, cert2);

    Requestor.X509CertRequestor r1 = auth.getCertRequestor(Protocol.REST, c1);
    Assert.assertNotNull(r1);
    Assert.assertEquals("cert-client1", r1.name());
    Assert.assertEquals(c1, r1.cert());
    Assert.assertTrue(r1.isPermitted(Permission.GEN_KEYPAIR));
    Assert.assertFalse(r1.isPermitted(Permission.ENROLL_CERT));
    Assert.assertTrue(r1.isCertprofilePermitted("ca2", "any"));
    Assert.assertTrue(r1.isAllCertprofilesPermitted("ca2"));
    Assert.assertFalse(r1.isCertprofilePermitted("ca1", "any"));
    // protocol not allowed for cert1
    Assert.assertNull(auth.getCertRequestor(Protocol.CMP, c1));

    Requestor.X509CertRequestor r2 = auth.getCertRequestor(Protocol.CMP, c2);
    Assert.assertNotNull(r2);
    Assert.assertTrue(r2.isCertprofilePermitted("anyCa", "tls"));
    Assert.assertFalse(r2.isCertprofilePermitted("anyCa", "other"));
    Assert.assertFalse(r2.isAllCertprofilesPermitted("anyCa"));

    // a certificate with the same subject but another key is not a requestor
    X509Cert other = new X509Cert(null, selfSigned("CN=client1"));
    Assert.assertNull(auth.getCertRequestor(Protocol.REST, other));
  }

  @Test
  public void revokeCas() throws Exception {
    // no revokeCas: the CAs of caProfiles
    Requestor u1 = auth.getPasswordRequestorByUser(Protocol.CMP, "user1");
    Assert.assertTrue(u1.isRevokeCaPermitted("ca1"));
    Assert.assertTrue(u1.isRevokeCaPermitted("CA1"));
    Assert.assertFalse(u1.isRevokeCaPermitted("ca2"));
    Assert.assertFalse(u1.isRevokeCaPermitted(null));

    // no revokeCas, caProfiles with ALL
    Requestor u2 = auth.getPasswordRequestorByUser(Protocol.CMP, "user2");
    Assert.assertTrue(u2.isRevokeCaPermitted("anyCa"));

    Requestor r1 = auth.getCertRequestor(Protocol.REST, new X509Cert(null, cert1));
    Assert.assertTrue(r1.isRevokeCaPermitted("ca2"));
    Assert.assertFalse(r1.isRevokeCaPermitted("ca1"));

    // revokeCas restricts, although caProfiles allows all CAs
    Requestor r2 = auth.getCertRequestor(Protocol.CMP, new X509Cert(null, cert2));
    Assert.assertTrue(r2.isRevokeCaPermitted("ca1"));
    Assert.assertTrue(r2.isRevokeCaPermitted("ca3"));
    Assert.assertFalse(r2.isRevokeCaPermitted("ca2"));
    Assert.assertTrue(r2.isCertprofilePermitted("ca2", "tls"));

    Path dir = Files.createTempDirectory("xipki-requestors-");
    String conf = "{\"passwords\": [\n"
        + "  {\"user\": \"all\", \"password\": \"p\", \"protocols\": [\"ALL\"],\n"
        + "   \"permissions\": [\"ALL\"], \"caProfiles\": [{\"ca\": \"ca1\", \"profiles\": "
        + "[\"ALL\"]}],\n"
        + "   \"revokeCas\": [\"all\"]},\n"
        + "  {\"user\": \"none\", \"password\": \"p\", \"protocols\": [\"ALL\"],\n"
        + "   \"permissions\": [\"ALL\"], \"caProfiles\": [{\"ca\": \"ca1\", \"profiles\": "
        + "[\"ALL\"]}],\n"
        + "   \"revokeCas\": []},\n"
        // ALL is case-insensitive everywhere
        + "  {\"user\": \"mixed\", \"password\": \"p\", \"protocols\": [\"aLl\"],\n"
        + "   \"permissions\": [\"All\"], \"caProfiles\": [{\"ca\": \"aLL\", \"profiles\": "
        + "[\"alL\"]}],\n"
        + "   \"revokeCas\": [\"ca1\", \"All\"]}]}";
    Files.writeString(dir.resolve("revoke-cas.json"), conf);
    SimpleRequestorAuthenticator a = new SimpleRequestorAuthenticator();
    a.init("revoke-cas.json", dir.toString());
    Assert.assertTrue(a.getPasswordRequestorByUser(Protocol.CMP, "all")
        .isRevokeCaPermitted("ca2"));
    // an empty list: no CA
    Requestor none = a.getPasswordRequestorByUser(Protocol.CMP, "none");
    Assert.assertFalse(none.isRevokeCaPermitted("ca1"));
    Assert.assertFalse(none.isRevokeCaPermitted("ca2"));

    for (Protocol p : Protocol.values()) {
      Requestor mixed = a.getPasswordRequestorByUser(p, "mixed");
      Assert.assertNotNull(p.name(), mixed);
      for (Permission perm : Permission.values()) {
        Assert.assertTrue(perm.name(), mixed.isPermitted(perm));
      }
      Assert.assertTrue(mixed.isCertprofilePermitted("anyCa", "anyProfile"));
      Assert.assertTrue(mixed.isRevokeCaPermitted("anyCa"));
    }
  }

  // ---------------- configuration ----------------

  @Test
  public void emptyConfiguration() throws Exception {
    Path dir = Files.createTempDirectory("xipki-requestors-");
    Files.writeString(dir.resolve("empty.json"), "{}");
    SimpleRequestorAuthenticator empty = new SimpleRequestorAuthenticator();
    empty.init("empty.json", dir.toString());
    Assert.assertNull(empty.getPasswordRequestorByUser(Protocol.CMP, "user1"));
    Assert.assertNull(empty.getSimplePasswordRequestorByKeyId(Protocol.CMP, new byte[1]));
    Assert.assertNull(empty.getCertRequestor(Protocol.CMP, new X509Cert(null, cert1)));
  }

  @Test
  public void invalidConfigurationsRejected() throws Exception {
    String entry = "{\"user\": \"u\", \"password\": \"p\", \"protocols\": [%s],"
        + " \"permissions\": [%s], \"caProfiles\": [%s]}";
    String caProfiles = "{\"ca\": \"ca1\", \"profiles\": [\"tls\"]}";
    String[][] invalid = {
        {"unknown permission", String.format(entry, "\"CMP\"", "\"FLY\"", caProfiles)},
        {"unknown protocol", String.format(entry, "\"FTP\"", "\"ALL\"", caProfiles)},
        {"no permissions", String.format(entry, "\"CMP\"", "", caProfiles)},
        {"no caProfiles", String.format(entry, "\"CMP\"", "\"ALL\"", "")},
        {"no profiles", String.format(entry, "\"CMP\"", "\"ALL\"",
            "{\"ca\": \"ca1\", \"profiles\": []}")},
        {"no user", "{\"password\": \"p\", \"protocols\": [\"CMP\"], \"permissions\": [\"ALL\"],"
            + " \"caProfiles\": [" + caProfiles + "]}"},
    };

    Path dir = Files.createTempDirectory("xipki-requestors-");
    StringBuilder failures = new StringBuilder();
    for (String[] m : invalid) {
      Files.writeString(dir.resolve("invalid.json"), "{\"passwords\": [" + m[1] + "]}");
      SimpleRequestorAuthenticator a = new SimpleRequestorAuthenticator();
      try {
        a.init("invalid.json", dir.toString());
        failures.append("\n").append(m[0]).append(": invalid configuration accepted");
      } catch (XiSecurityException e) {
        // expected
      } catch (RuntimeException e) {
        failures.append("\n").append(m[0]).append(": rejected with ").append(e)
            .append(" instead of a XiSecurityException");
      }
    }
    Assert.assertEquals("", failures.toString());

    // configuration file does not exist
    Assert.assertThrows(XiSecurityException.class,
        () -> new SimpleRequestorAuthenticator().init("no-such-file.json", dir.toString()));
  }

  // ---------------- helpers ----------------

  private static byte[] selfSigned(String subject) throws Exception {
    KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
    gen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = gen.generateKeyPair();
    X500Name name = new X500Name(subject);
    Date notBefore = new Date(System.currentTimeMillis() - 60_000);
    Date notAfter = new Date(System.currentTimeMillis() + 86_400_000);
    return new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(System.nanoTime()),
        notBefore, notAfter, name, kp.getPublic())
        .build(new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate()))
        .getEncoded();
  }

}
