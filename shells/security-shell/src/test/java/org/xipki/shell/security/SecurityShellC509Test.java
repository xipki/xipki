// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.security;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.attr.C509KemPopNonce;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.kem.C509KemChall;
import org.xipki.c509.registry.ConstAttributeType;
import org.xipki.codec.Base64;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.C509BytesSubjectPublicKeyInfo;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstPublicKeyAlgorithm;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.api.SecretWithEncap;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.kem.KemPop;
import org.xipki.pkix.pkcs11.P11CompositeKey;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.misc.DateUtil;
import org.xipki.util.password.PBEPasswordService;
import org.xipki.util.password.Passwords;
import picocli.CommandLine;

import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The commands of the security shell (C509), executed as in the CLI (picocli, root command of
 * the module), in a temporary shell home ({@code org.xipki.shell.home}) with
 * {@code xipki/etc/security.json}: PKCS#11 module {@code default} with the in-memory HSM xihsm,
 * and {@code xipki/security/password.cfg} with the master password of PBE in a file, read by
 * {@link SecurityRuntime#initPasswords()} as in the CLIs.
 *
 * @author Lijun Liao (xipki)
 */
public class SecurityShellC509Test {

  private static final String PWD = "CHANGEIT";

  private static final String MASTER_PASSWORD = "master-1234";

  private static final String P11_PIN = "123456";

  private static final Pattern QUOTED = Pattern.compile("'(.*)'");

  private static final AtomicInteger COUNTER = new AtomicInteger();

  private static Path work;

  /** PKCS#12 keystores (password {@link #PWD}) with P-256, Ed25519 and ML-DSA keys. */
  private static Path ecP12;

  private static Path edP12;

  private static Path mldsaP12;

  @BeforeClass
  public static void init() throws Exception {
    Path home = Files.createTempDirectory("xipki-c509-security-shell");
    work = Files.createDirectories(home.resolve("work"));
    Path etc = Files.createDirectories(home.resolve("xipki/etc"));
    Path security = Files.createDirectories(home.resolve("xipki/security"));

    Path pkcs11Conf = security.resolve("pkcs11.json");
    Files.writeString(pkcs11Conf, "{\"modules\": [{\"name\": \"default\","
        + " \"readonly\": false, \"user\": \"CKU_USER\", \"numSessions\": 10,"
        + " \"nativeLibraries\": [{\"path\": \"xihsm:mem:vendor=xihsm\"}],"
        + " \"passwordSets\": [{\"passwords\": [\"" + P11_PIN + "\"]}]}]}");
    Files.writeString(etc.resolve("security.json"), "{\"pkcs11Conf\": {\"file\": \""
        + pkcs11Conf.toAbsolutePath().toString().replace("\\", "/") + "\"}}");

    Files.writeString(security.resolve("masterpassword.secret"), MASTER_PASSWORD);
    Files.writeString(security.resolve("password.cfg"),
        "pbeCallback = FILE file=masterpassword.secret\n");

    System.setProperty("org.xipki.shell.home", home.toString());
    SecurityRuntime.initPasswords();

    ecP12 = newP12("P256");
    edP12 = newP12("ED25519");
    mldsaP12 = newP12("MLDSA44");
  }

  @AfterClass
  public static void shutdown() {
    System.clearProperty("org.xipki.shell.home");
  }

  // ----- passwords -----

  @Test
  public void obfuscateAndDeobfuscate() throws Exception {
    String obf = quoted(ok("secret-1\n", "obfuscate"));
    Assert.assertTrue(obf, obf.startsWith("OBF:"));
    Assert.assertEquals("secret-1", quoted(ok(null, "deobfuscate", "--password", obf)));

    Path obfFile = file("pwd.obf");
    ok("secret-2\n", "obfuscate", "--out", obfFile.toString());
    Path plainFile = file("pwd.txt");
    ok(null, "deobfuscate", "--password-file", obfFile.toString(), "--out", plainFile.toString());
    Assert.assertEquals("secret-2", Files.readString(plainFile));
  }

  @Test
  public void obfuscateWithQuorum() throws Exception {
    // -k 2: the password is the concatenation of the two parts
    String obf = quoted(ok("ab\ncd\n", "obfuscate", "-k", "2"));
    Assert.assertEquals("abcd", quoted(ok(null, "deobfuscate", "--password", obf)));

    String pbe = quoted(ok("ef\ngh\nij\n", "pbe-enc", "-k", "3"));
    Assert.assertEquals("efghij", quoted(ok(null, "pbe-dec", "--password", pbe)));
  }

  @Test
  public void deobfuscateRejectsInvalidInput() throws Exception {
    assertFails("exactly one of password and password-file", "deobfuscate");
    assertFails("does not start with OBF:", "deobfuscate", "--password", "PBE:abc");
  }

  @Test
  public void pbeEncryptAndDecrypt() throws Exception {
    String pbe = quoted(ok("pbe-secret\n", "pbe-enc"));
    Assert.assertTrue(pbe, pbe.startsWith("PBE:"));
    Assert.assertEquals("pbe-secret", quoted(ok(null, "pbe-dec", "--password", pbe)));
    Assert.assertEquals("pbe-secret", new String(Passwords.resolvePassword(pbe)));
    // encrypted with the master password of xipki/security/masterpassword.secret
    Assert.assertEquals("pbe-secret", new String(PBEPasswordService.decryptPassword(
        MASTER_PASSWORD.toCharArray(), pbe)));

    assertFails("does not start with PBE:", "pbe-dec", "--password", "OBF:abc");
  }

  // ----- PKCS#12 keystores and certificates -----

  @Test
  public void keypairP12AndExportCert() throws Exception {
    for (Path p12 : List.of(ecP12, edP12, mldsaP12)) {
      C509Cert cert = p12Cert(p12);

      Path der = file("cert.cbor");
      ok(null, "export-cert-p12", "--p12", p12.toString(), "--password", PWD,
          "--out", der.toString());
      Assert.assertArrayEquals(cert.getEncoded(), Files.readAllBytes(der));

      Path pem = file("cert.pem");
      ok(null, "export-cert-p12", "--p12", p12.toString(), "--password", PWD,
          "--outform", "pem", "--out", pem.toString());
      Assert.assertTrue(Files.readString(pem).startsWith("-----BEGIN "));
      Assert.assertArrayEquals(cert.getEncoded(),
          C509Util.parseCert(pem.toFile()).getEncoded());
    }
  }

  @Test
  public void keypairP12RejectsWrongPassword() throws Exception {
    assertFails(null, "export-cert-p12", "--p12", ecP12.toString(), "--password", "wrong",
        "--out", file("x.cbor").toString());
  }

  @Test
  public void certInfo() throws Exception {
    C509Cert cert = p12Cert(ecP12);
    String in = exportCert(ecP12).toString();

    Assert.assertEquals(cert.serialNumber().toString(),
        ok(null, "cert-info", "--in", in, "--serial").trim());
    Assert.assertEquals("0x" + cert.serialNumber().toString(16),
        ok(null, "cert-info", "--in", in, "--serial", "--hex").trim());
    Assert.assertEquals(cert.subject().getNameText(),
        ok(null, "cert-info", "--in", in, "--subject").trim());
    Assert.assertEquals(cert.issuer().getNameText(),
        ok(null, "cert-info", "--in", in, "--issuer").trim());
    Assert.assertEquals(DateUtil.toUtcTimeyyyyMMddhhmmss(cert.notBefore()) + "Z",
        ok(null, "cert-info", "--in", in, "--not-before").trim());
    Assert.assertEquals(DateUtil.toUtcTimeyyyyMMddhhmmss(cert.notAfter()) + "Z",
        ok(null, "cert-info", "--in", in, "--not-after").trim());
    Assert.assertEquals(HashAlgo.SHA256.hexHash(cert.getEncoded()),
        ok(null, "cert-info", "--in", in, "--fingerprint").trim());
  }

  @Test
  public void pkcs12AndExportKeyCertPem() throws Exception {
    Path keyPem = file("key.pem");
    Path certPem = file("cert.pem");
    ok(null, "pkcs12", "--p12", ecP12.toString(), "--password", PWD,
        "--key-out", keyPem.toString(), "--cert-out", certPem.toString());

    String keyText = Files.readString(keyPem);
    Assert.assertTrue(keyText, keyText.startsWith("-----BEGIN PRIVATE KEY-----"));
    Assert.assertArrayEquals(p12Cert(ecP12).getEncoded(),
        C509Util.parseCert(certPem.toFile()).getEncoded());

    // export-keycert-pem: from one PEM file with key and certificate
    Path both = file("keycert.pem");
    Files.writeString(both, keyText + Files.readString(certPem));
    Path keyDer = file("key.der");
    Path certDer = file("cert.cbor");
    ok(null, "export-keycert-pem", both.toString(), keyDer.toString(), certDer.toString());
    Assert.assertArrayEquals(p12Key(ecP12).getEncoded(), Files.readAllBytes(keyDer));
    Assert.assertArrayEquals(p12Cert(ecP12).getEncoded(), Files.readAllBytes(certDer));
  }

  @Test
  public void updateCertP12() throws Exception {
    Path p12 = newP12("P256");
    C509Cert cert = p12Cert(p12);
    Path certFile = exportCert(p12);

    String out = ok(null, "update-cert-p12", "--p12", p12.toString(), "--password", PWD,
        "--cert", certFile.toString());
    Assert.assertTrue(out, out.contains("updated certificate"));
    Assert.assertArrayEquals(cert.getEncoded(), p12Cert(p12).getEncoded());

    // the certificate of another key is rejected, the keystore is unchanged
    byte[] before = Files.readAllBytes(p12);
    assertFails(null, "update-cert-p12", "--p12", p12.toString(), "--password", PWD,
        "--cert", exportCert(ecP12).toString());
    Assert.assertArrayEquals(before, Files.readAllBytes(p12));
  }

  @Test
  public void secretkeyP12() throws Exception {
    Path aes = file("aes.jceks");
    ok(null, "secretkey-p12", "--key-type", "AES", "--key-size", "256", "--password", PWD,
        "--out", aes.toString());
    Assert.assertEquals(32, jceksSecretKey(aes).getEncoded().length);

    assertFails("key-size is not specified", "secretkey-p12", "--key-type", "AES",
        "--password", PWD, "--out", file("aes2.jceks").toString());
  }

  @Test
  public void convertKeystore() throws Exception {
    // PKCS#12 -> PKCS#12 with another password: same key and certificate
    Path p12 = file("conv.p12");
    ok(null, "convert-keystore", "--in", ecP12.toString(), "--intype", "PKCS12",
        "--inpwd", PWD, "--out", p12.toString(), "--outtype", "PKCS12", "--outpwd", PWD);
    Assert.assertArrayEquals(p12Key(ecP12).getEncoded(), p12Key(p12).getEncoded());
    Assert.assertArrayEquals(p12Cert(ecP12).getEncoded(), p12Cert(p12).getEncoded());

    // PKCS#12 -> PEM, unencrypted (NONE) and encrypted
    Path pem = file("conv.pem");
    ok(null, "convert-keystore", "--in", ecP12.toString(), "--intype", "PKCS12",
        "--inpwd", PWD, "--out", pem.toString(), "--outtype", "PEM", "--outpwd", "NONE");
    String text = Files.readString(pem);
    Assert.assertTrue(text, text.contains("-----BEGIN PRIVATE KEY-----"));

    Path encPem = file("conv-enc.pem");
    ok(null, "convert-keystore", "--in", ecP12.toString(), "--intype", "PKCS12",
        "--inpwd", PWD, "--out", encPem.toString(), "--outtype", "PEM", "--outpwd", "pwd3");
    text = Files.readString(encPem);
    Assert.assertTrue(text, text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
    Assert.assertFalse(text, text.contains("-----BEGIN PRIVATE KEY-----"));

    assertFails("in and out cannot be the same", "convert-keystore", "--in", ecP12.toString(),
        "--intype", "PKCS12", "--inpwd", PWD, "--out", ecP12.toString(),
        "--outtype", "PKCS12", "--outpwd", PWD);
  }

  @Test
  public void importCertNewKeystore() throws Exception {
    // new keystore: two certificates with the same common name get the aliases CN and CN-2
    Path ks = file("trust-new.p12");
    ok(null, "import-cert", "--keystore", ks.toString(), "--type", "PKCS12", "--password", PWD,
        "--cert", exportCert(ecP12) + "," + exportCert(edP12));
    List<byte[]> certs = trustedCerts(ks);
    Assert.assertEquals(2, certs.size());
  }

  @Test
  public void importCertExistingKeystore() throws Exception {
    Path ks = file("trust.p12");
    ok(null, "import-cert", "--keystore", ks.toString(), "--type", "PKCS12", "--password", PWD,
        "--cert", exportCert(ecP12) + "," + exportCert(edP12));
    // existing keystore: further certificate, the replacement of the file is confirmed
    ok("yes\n", "import-cert", "--keystore", ks.toString(), "--type", "PKCS12",
        "--password", PWD, "--cert", exportCert(mldsaP12).toString());

    List<byte[]> certs = trustedCerts(ks);
    Assert.assertEquals(3, certs.size());
    for (Path p12 : List.of(ecP12, edP12, mldsaP12)) {
      byte[] expected = p12Cert(p12).getEncoded();
      Assert.assertTrue(certs.stream().anyMatch(c -> java.util.Arrays.equals(c, expected)));
    }
  }

  // ----- CSR -----

  /**
   * KEM proof of possession (draft-liao-ace-est-c509): export-pubkey-p12 writes the request of
   * the EST operation kemc, csr-p12 --kem-challenge builds the CSR from the challenge. The test
   * plays the EST server: encapsulation, then the checks of the server.
   */
  @Test
  public void csrP12WithKemChallenge() throws Exception {
    String[][] cases = {{"MLKEM768", "hmacWithSHA256"}, {"X25519", "hmacWithSHA384"},
        {"P256", "hmacWithSHA512"}, {"MLKEM768-X25519", "hmacWithSHA256"}};
    for (String[] c : cases) {
      Path p12 = newP12(c[0]);
      Path pubkey = file("kemc.req");
      ok(null, "export-pubkey-p12", "--c509", "--p12", p12.toString(), "--password", PWD,
          "--out", pubkey.toString());
      byte[] request = Files.readAllBytes(pubkey);
      C509SubjectPublicKeyInfo spki = C509SubjectPublicKeyInfo.parse(request);
      Assert.assertArrayEquals(c[0], p12Cert(p12).getCert().subjectPublicKey().getEncoded(),
          request);

      // the server
      byte[] keyId = HashAlgo.SHA256.hash(request);
      byte[] serverId = new byte[32];
      new SecureRandom().nextBytes(serverId);
      SecretWithEncap encap = KemPop.encapsulate(KeySpec.ofPublicKey(spki),
          SubjectPublicKeyInfoVariant.ofC509(spki));
      byte[] chall = new C509KemChall(keyId, serverId, encap.encap(), 300L).getEncoded();

      // the challenge as in the HTTP response (base64) and binary
      for (boolean base64 : new boolean[]{true, false}) {
        Path challFile = file("kemc.resp");
        Files.write(challFile, base64 ? Base64.encodeToByte(chall) : chall);
        Path csrFile = file("kem.csr");
        ok(null, "csr-p12", "--c509", "--p12", p12.toString(), "--password", PWD,
            "--kem-challenge", challFile.toString(), "--kem-mac", c[1],
            "--subject", "CN=kemc.example.org,O=myorg,C=DE", "--out", csrFile.toString());

        C509CertificationRequest csr =
            C509CertificationRequest.parse(Files.readAllBytes(csrFile));
        C509SubjectPublicKeyInfo ref = csr.subjectPublicKey();
        Assert.assertEquals(ConstPublicKeyAlgorithm.kemKeyRef, ref.algorithm());
        Assert.assertArrayEquals(keyId,
            ((C509BytesSubjectPublicKeyInfo) ref).publicKeyData());
        C509KemPopNonce nonce = csr.attributes().firstValue(ConstAttributeType.kemPopNonce,
            C509KemPopNonce.class);
        Assert.assertNotNull(c[0], nonce);
        int macAlg = csr.signatureAlgorithm();
        Assert.assertEquals(c[1], ConstSignatureAlgorithm.name(macAlg));
        byte[] expected = KemPop.mac(macAlg, encap.secret(), KemPop.macData(keyId, serverId,
            nonce.nonce(), encap.encap(), csr.body().getEncoded()));
        Assert.assertArrayEquals(c[0], expected,
            ((BytesSignatureValue) csr.signature()).value());
      }
    }
  }

  @Test
  public void csrP12KemChallengeOfOtherKeyIsRejected() throws Exception {
    Path p12 = newP12("X25519");
    Path other = newP12("X25519");
    Path pubkey = file("kemc.req");
    ok(null, "export-pubkey-p12", "--c509", "--p12", other.toString(), "--password", PWD,
        "--out", pubkey.toString());
    byte[] request = Files.readAllBytes(pubkey);
    C509SubjectPublicKeyInfo spki = C509SubjectPublicKeyInfo.parse(request);
    SecretWithEncap encap = KemPop.encapsulate(KeySpec.X25519,
        SubjectPublicKeyInfoVariant.ofC509(spki));
    Path challFile = file("kemc.resp");
    Files.write(challFile, new C509KemChall(HashAlgo.SHA256.hash(request), new byte[32],
        encap.encap(), null).getEncoded());
    assertFails("not issued for the key", "csr-p12", "--c509", "--p12", p12.toString(),
        "--password", PWD, "--kem-challenge", challFile.toString(),
        "--subject", "CN=kemc.example.org", "--out", file("kem.csr").toString());
  }

  @Test
  public void csrP12() throws Exception {
    Path csrFile = file("ext.csr");
    ok(null, "csr-p12", "--c509", "--p12", ecP12.toString(), "--password", PWD,
        "--subject", "CN=csr1,O=myorg,C=DE", "--keyusage", "digitalSignature",
        "-c", "challenge-1", "--out", csrFile.toString());

    C509CertificationRequest csr = C509Util.parseCsr(csrFile.toFile());
    Assert.assertEquals("challenge-1", csr.challengePassword());
    Assert.assertNotNull("requested extensions", csr.requestedExtensions());
    assertPopValid(csrFile, true);
  }

  @Test
  public void csrP12OfKeyTypes() throws Exception {
    for (Path p12 : List.of(ecP12, edP12, mldsaP12)) {
      Path csrFile = file("key.csr");
      ok(null, "csr-p12", "--c509", "--p12", p12.toString(), "--password", PWD,
          "--subject", "CN=key-types", "--out", csrFile.toString());
      assertPopValid(csrFile, true);
    }
  }

  @Test
  public void csrP12SubjectFromCertificate() throws Exception {
    C509Cert cert = p12Cert(ecP12);
    // no subject: the subject of the certificate of the signer
    Path csrFile = file("nosubj.csr");
    ok(null, "csr-p12", "--c509", "--p12", ecP12.toString(), "--password", PWD,
        "--out", csrFile.toString());
    Assert.assertEquals(cert.subject().getNameText(),
        C509Util.parseCsr(csrFile.toFile()).subject().getNameText());
  }

  @Test
  public void csrP12PemLabel() throws Exception {
    Path certFile = file("pemlabel.crt");
    Files.write(certFile, p12Cert(ecP12).getEncoded());

    // without and with --cert
    String[][] optionsList = {{"--subject", "CN=pem"}, {"--cert", certFile.toString()}};
    for (String[] options : optionsList) {
      Path csrFile = file("pem.csr");
      ok(null, "csr-p12", "--c509", "--p12", ecP12.toString(), "--password", PWD,
          options[0], options[1], "--outform", "pem", "--out", csrFile.toString());
      String pem = Files.readString(csrFile);
      Assert.assertTrue(pem, pem.startsWith("-----BEGIN C509 CERTIFICATE REQUEST-----"));
      Assert.assertTrue(pem,
          pem.trim().endsWith("-----END C509 CERTIFICATE REQUEST-----"));
      assertPopValid(csrFile, true);
    }
  }

  @Test
  public void validateCsrDetectsModifiedCsr() throws Exception {
    Path csrFile = file("mod.csr");
    ok(null, "csr-p12", "--c509", "--p12", ecP12.toString(), "--password", PWD,
        "--subject", "CN=original", "--out", csrFile.toString());

    // replace the subject: the signature does not match any more
    byte[] encoded = Files.readAllBytes(csrFile);
    byte[] from = "original".getBytes(StandardCharsets.US_ASCII);
    byte[] to = "modified".getBytes(StandardCharsets.US_ASCII);
    int idx = indexOf(encoded, from);
    Assert.assertTrue("subject in CSR", idx >= 0);
    System.arraycopy(to, 0, encoded, idx, to.length);
    Path modified = file("mod2.csr");
    Files.write(modified, encoded);

    assertPopValid(modified, false);
  }

  // ----- PKCS#11 (xihsm) -----

  @Test
  public void keypairP11AndCsr() throws Exception {
    for (String keyspec : List.of("P256", "ED25519", "MLDSA44")) {
      String label = "k-" + keyspec.toLowerCase() + "-" + COUNTER.incrementAndGet();
      String out = ok(null, "keypair-p11", "--keyspec", keyspec, "--label", label);
      Assert.assertTrue(out, out.contains("generated " + keyspec + " key"));
      Assert.assertEquals("true", ok(null, "object-exists-p11", "--label", label).trim());

      Path csrFile = file("p11.csr");
      ok(null, "csr-p11", "--c509", "--label", label, "--subject", "CN=" + label,
          "--out", csrFile.toString());
      assertPopValid(csrFile, true);

      out = ok(null, "delete-key-p11", "--label", label, "-f");
      Assert.assertTrue(out, out.contains("deleted identity"));
      Assert.assertEquals("false", ok(null, "object-exists-p11", "--label", label).trim());
    }
  }

  @Test
  public void keypairP11Composite() throws Exception {
    String core = "k-comp-" + COUNTER.incrementAndGet();
    String label = P11CompositeKey.COMPOSITE_LABEL_PREFIX + core;
    ok(null, "keypair-p11", "--keyspec", "MLDSA44_P256", "--label", label);
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label",
        P11CompositeKey.COMP_PQC_LABEL_PREFIX + core).trim());
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label",
        P11CompositeKey.COMP_TRAD_LABEL_PREFIX + core).trim());
    ok(null, "delete-key-p11", "--label", label, "-f");
    Assert.assertEquals("false", ok(null, "object-exists-p11", "--label",
        P11CompositeKey.COMP_PQC_LABEL_PREFIX + core).trim());
  }

  @Test
  public void secretkeyP11() throws Exception {
    String label = "s-aes-" + COUNTER.incrementAndGet();
    ok(null, "secretkey-p11", "--key-type", "AES", "--key-size", "256", "--label", label);
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label", label).trim());
    String out = ok(null, "delete-objects-p11", "--label", label, "-f");
    Assert.assertTrue(out, out.contains("deleted 1 objects"));
    assertFails("not multiple of 8", "secretkey-p11", "--key-type", "AES", "--key-size", "255",
        "--label", "s-x");
  }

  @Test
  public void importSecretkeyP11() throws Exception {
    Path aes = file("imp.jceks");
    ok(null, "secretkey-p12", "--key-type", "AES", "--key-size", "128", "--password", PWD,
        "--out", aes.toString());
    String label = "s-imp-" + COUNTER.incrementAndGet();
    String out = ok(null, "import-secretkey-p11", "--key-type", "AES",
        "--keystore", aes.toString(), "--password", PWD, "--label", label);
    Assert.assertTrue(out, out.contains("imported AES key"));
    ok(null, "delete-objects-p11", "--label", label, "-f");
  }

  @Test
  public void tokenInfoP11() throws Exception {
    String out = ok(null, "token-info-p11");
    Assert.assertTrue(out, out.contains("module: default"));
    Assert.assertTrue(out, out.contains("slot[0]"));
    assertFails("module nosuch is not defined", "token-info-p11", "--module", "nosuch");
  }

  @Test
  public void deleteKeyP11Confirmation() throws Exception {
    // without --force: the deletion must be confirmed (3 times)
    String label = "k-confirm-" + COUNTER.incrementAndGet();
    ok(null, "keypair-p11", "--keyspec", "P256", "--label", label);
    ok("no\n", "delete-key-p11", "--label", label);
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label", label).trim());
    ok("yes\nyes\nyes\n", "delete-key-p11", "--label", label);
    Assert.assertEquals("false", ok(null, "object-exists-p11", "--label", label).trim());
  }

  @Test
  public void deleteAllObjectsP11ConfirmedThreeTimes() throws Exception {
    String slot = lastSlot();
    String label = "k-all-" + COUNTER.incrementAndGet();
    ok(null, "keypair-p11", "--slot", slot, "--keyspec", "P256", "--label", label);
    String out = ok("yes\nyes\nyes\n", "delete-all-objects-p11", "--slot", slot);
    Assert.assertTrue(out, out.contains("Destroyed"));
    Assert.assertEquals("false", ok(null, "object-exists-p11", "--slot", slot,
        "--label", label).trim());
  }

  // ----- misc -----

  @Test
  public void cryptoInfo() throws Exception {
    Assert.assertFalse(ok(null, "crypto-info").isBlank());
  }

  // ----- helpers -----

  private static String lastSlot() throws Exception {
    Matcher m = Pattern.compile("slot\\[(\\d+)\\]").matcher(ok(null, "token-info-p11"));
    String last = null;
    while (m.find()) {
      last = m.group(1);
    }
    Assert.assertNotNull("slots", last);
    return last;
  }

  private static void assertPopValid(Path csrFile, boolean valid) throws Exception {
    String out = ok(null, "validate-csr", "--csr", csrFile.toString());
    Assert.assertTrue(out, out.contains(valid ? "The POP is valid" : "The POP is invalid"));
  }

  private static Path newP12(String keyspec) throws Exception {
    Path p12 = file(keyspec.toLowerCase() + ".p12");
    ok(null, "keypair-p12", "--c509", "--keyspec", keyspec,
        "--password", PWD, "--out", p12.toString());
    return p12;
  }

  private static Path exportCert(Path p12) throws Exception {
    Path der = file("exported.cbor");
    ok(null, "export-cert-p12", "--p12", p12.toString(), "--password", PWD,
        "--out", der.toString());
    return der;
  }

  private static C509Cert p12Cert(Path p12) throws Exception {
    try (InputStream in = Files.newInputStream(p12)) {
      return KeypairWithCert.fromPKCS12Keystore(in, PWD.toCharArray(), null,
          PWD.toCharArray(), (CertVariant) null).certChain()[0].c509();
    }
  }

  private static PrivateKeyInfo p12Key(Path p12) throws Exception {
    Pkcs12KeyStore ks;
    try (InputStream in = Files.newInputStream(p12)) {
      ks = KeyUtil.loadPKCS12KeyStore(in, PWD.toCharArray());
    }
    for (String alias : ks.aliases()) {
      if (ks.isKeyEntry(alias)) {
        return ks.getKey(alias);
      }
    }
    throw new AssertionError("no key entry in " + p12);
  }

  private static List<byte[]> trustedCerts(Path ks) throws Exception {
    Pkcs12KeyStore p12;
    try (InputStream in = Files.newInputStream(ks)) {
      p12 = KeyUtil.loadPKCS12KeyStore(in, PWD.toCharArray());
    }
    List<byte[]> certs = new ArrayList<>();
    for (String alias : p12.aliases()) {
      certs.add(p12.getC509Certificate(alias).getEncoded());
    }
    return certs;
  }

  private static SecretKey jceksSecretKey(Path file) throws Exception {
    KeyStore ks;
    try (InputStream in = Files.newInputStream(file)) {
      ks = KeyUtil.loadKeyStore("JCEKS", in, PWD.toCharArray());
    }
    for (String alias : Collections.list(ks.aliases())) {
      Key key = ks.getKey(alias, PWD.toCharArray());
      if (key instanceof SecretKey) {
        return (SecretKey) key;
      }
    }
    throw new AssertionError("no secret key in " + file);
  }

  private static int indexOf(byte[] data, byte[] pattern) {
    outer:
    for (int i = 0; i <= data.length - pattern.length; i++) {
      for (int j = 0; j < pattern.length; j++) {
        if (data[i + j] != pattern[j]) {
          continue outer;
        }
      }
      return i;
    }
    return -1;
  }

  /** A new file (not existing: an existing file would be confirmed on stdin) in the work dir. */
  private static Path file(String name) {
    return work.resolve(COUNTER.incrementAndGet() + "-" + name);
  }

  private static String quoted(String out) {
    Matcher m = QUOTED.matcher(out);
    Assert.assertTrue(out, m.find());
    return m.group(1);
  }

  /** Runs the command, asserts success and returns the output. */
  private static String ok(String stdin, String... args) throws Exception {
    Result r = run(stdin, args);
    Assert.assertEquals(String.join(" ", args) + "\nout: " + r.out + "\nerr: " + r.err,
        0, r.exitCode);
    return r.out;
  }

  /** Runs the command and asserts that it fails with the given text in the error output. */
  private static void assertFails(String expectedText, String... args) throws Exception {
    Result r = run(null, args);
    Assert.assertNotEquals(String.join(" ", args) + "\nout: " + r.out, 0, r.exitCode);
    if (expectedText != null) {
      Assert.assertTrue("expected '" + expectedText + "' in\n" + r.err,
          r.err.contains(expectedText));
    }
  }

  private static Result run(String stdin, String... args) {
    InputStream oldIn = System.in;
    PrintStream oldOut = System.out;
    StringWriter out = new StringWriter();
    StringWriter err = new StringWriter();
    ByteArrayOutputStream sysOut = new ByteArrayOutputStream();
    try {
      System.setIn(new ByteArrayInputStream(
          (stdin == null ? "" : stdin).getBytes(StandardCharsets.UTF_8)));
      System.setOut(new PrintStream(sysOut, true, StandardCharsets.UTF_8));
      CommandLine cl = new CommandLine(new SecurityShellMain.RootCommand());
      cl.setOut(new PrintWriter(out, true));
      cl.setErr(new PrintWriter(err, true));
      int exitCode = cl.execute(args);
      return new Result(exitCode, out + sysOut.toString(StandardCharsets.UTF_8), err.toString());
    } finally {
      System.setIn(oldIn);
      System.setOut(oldOut);
    }
  }

  private static final class Result {

    private final int exitCode;

    private final String out;

    private final String err;

    private Result(int exitCode, String out, String err) {
      this.exitCode = exitCode;
      this.out = out;
      this.err = err;
    }

  }

}
