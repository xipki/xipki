// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.security;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.cms.CertificateChoice;
import org.xipki.asn1.cms.ContentInfo;
import org.xipki.asn1.cms.RevocationInfoChoice;
import org.xipki.asn1.cms.SignedData;
import org.xipki.asn1.cms.SignerInfos;
import org.xipki.asn1.est.ChangeSubjectName;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.X509CertificateList;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.c509.kem.C509KemChall;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Encoding;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.asn1.x509.id.CmsOIDs;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.asn1.x509.id.XipkiOIDs;
import org.xipki.crypto.api.SecretWithEncap;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.kem.KemPop;
import org.xipki.pkix.pkcs11.P11CompositeKey;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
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
import java.nio.file.Paths;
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
 * The commands of the security shell, executed as in the CLI (picocli, root command of the
 * module), in a temporary shell home ({@code org.xipki.shell.home}) with
 * {@code xipki/etc/security.json}: PKCS#11 module {@code default} with the in-memory HSM xihsm,
 * and {@code xipki/security/password.cfg} with the master password of PBE in a file, read by
 * {@link SecurityRuntime#initPasswords()} as in the CLIs.
 *
 * @author Lijun Liao (xipki)
 */
public class SecurityShellX509Test {

  private static final String PWD = "CHANGEIT";

  private static final String MASTER_PASSWORD = "master-1234";

  private static final String P11_PIN = "123456";

  private static final Path CRL_DIR = Paths.get("src/test/resources/crls");

  private static final Pattern QUOTED = Pattern.compile("'(.*)'");

  private static final AtomicInteger COUNTER = new AtomicInteger();

  private static Path home;

  private static Path work;

  /** PKCS#12 keystores (password {@link #PWD}) with P-256, RSA, Ed25519 and ML-DSA keys. */
  private static Path ecP12;

  private static Path rsaP12;

  private static Path edP12;

  private static Path mldsaP12;

  @BeforeClass
  public static void init() throws Exception {
    home = Files.createTempDirectory("xipki-security-shell");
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
    Path passwordCfg = security.resolve("password.cfg");
    Files.writeString(passwordCfg, "pbeCallback = FILE file=masterpassword.secret\n");

    System.setProperty("org.xipki.shell.home", home.toString());
    SecurityRuntime.initPasswords();

    ecP12 = newP12("P256");
    rsaP12 = newP12("RSA2048");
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

    Path pbeFile = file("pwd.pbe");
    ok("pbe-2\n", "pbe-enc", "--out", pbeFile.toString());
    Path plainFile = file("pwd-pbe.txt");
    ok(null, "pbe-dec", "--password-file", pbeFile.toString(), "--out", plainFile.toString());
    Assert.assertEquals("pbe-2", Files.readString(plainFile));

    assertFails("does not start with PBE:", "pbe-dec", "--password", "OBF:abc");
  }

  // ----- PKCS#12 keystores and certificates -----

  @Test
  public void keypairP12AndExportCert() throws Exception {
    for (Path p12 : List.of(ecP12, rsaP12, edP12, mldsaP12)) {
      X509Cert cert = p12Cert(p12);

      Path der = file("cert.der");
      ok(null, "export-cert-p12", "--p12", p12.toString(), "--password", PWD,
          "--out", der.toString());
      Assert.assertArrayEquals(cert.getEncoded(), Files.readAllBytes(der));

      Path pem = file("cert.pem");
      ok(null, "export-cert-p12", "--p12", p12.toString(), "--password", PWD,
          "--outform", "pem", "--out", pem.toString());
      Assert.assertTrue(Files.readString(pem).startsWith("-----BEGIN CERTIFICATE-----"));
      Assert.assertEquals(cert, X509Util.parseCert(pem.toFile()));
    }
  }

  @Test
  public void keypairP12RejectsWrongPassword() throws Exception {
    assertFails(null, "export-cert-p12", "--p12", ecP12.toString(), "--password", "wrong",
        "--out", file("x.der").toString());
  }

  @Test
  public void certInfo() throws Exception {
    X509Cert cert = p12Cert(ecP12);
    String in = exportCert(ecP12).toString();

    Assert.assertEquals(cert.serialNumber().toString(),
        ok(null, "cert-info", "--in", in, "--serial").trim());
    Assert.assertEquals("0x" + cert.serialNumber().toString(16),
        ok(null, "cert-info", "--in", in, "--serial", "--hex").trim());
    Assert.assertEquals(DateUtil.toUtcTimeyyyyMMddhhmmss(cert.notBefore()) + "Z",
        ok(null, "cert-info", "--in", in, "--not-before").trim());
    Assert.assertEquals(DateUtil.toUtcTimeyyyyMMddhhmmss(cert.notAfter()) + "Z",
        ok(null, "cert-info", "--in", in, "--not-after").trim());
    Assert.assertEquals(HashAlgo.SHA256.hexHash(cert.getEncoded()),
        ok(null, "cert-info", "--in", in, "--fingerprint").trim());
    Assert.assertEquals(HashAlgo.SHA1.hexHash(cert.getEncoded()),
        ok(null, "cert-info", "--in", in, "--fingerprint", "--hash", "SHA1").trim());
  }

  @Test
  public void certInfoSubjectAndIssuer() throws Exception {
    X509Cert cert = p12Cert(ecP12);
    String in = exportCert(ecP12).toString();
    Assert.assertEquals(cert.subjectText(),
        ok(null, "cert-info", "--in", in, "--subject").trim());
    Assert.assertEquals(X509Util.nameText(cert.issuer()),
        ok(null, "cert-info", "--in", in, "--issuer").trim());

    Path crlFile = CRL_DIR.resolve("revoked-certs.crl");
    X509CertificateList crl = X509CertificateList.fromEncoded(
        CertUtil.toRawEncoded(Files.readAllBytes(crlFile)));
    Assert.assertEquals(X509Util.nameText(crl.getIssuer()),
        ok(null, "crl-info", "--in", crlFile.toString(), "--issuer").trim());
  }

  @Test
  public void crlInfo() throws Exception {
    Path crlFile = CRL_DIR.resolve("revoked-certs.crl");
    X509CertificateList crl = X509CertificateList.fromEncoded(
        CertUtil.toRawEncoded(Files.readAllBytes(crlFile)));
    String in = crlFile.toString();

    Extension crlNumberExtn = crl.getExtension(ExtensionOIDs.cRLNumber);
    Assert.assertNotNull("crlNumber", crlNumberExtn);
    Assert.assertEquals(crlNumberExtn.cRLNumber().toString(),
        ok(null, "crl-info", "--in", in, "--crlnumber").trim());
    Assert.assertEquals(DateUtil.toUtcTimeyyyyMMddhhmmss(crl.thisUpdate()) + "Z",
        ok(null, "crl-info", "--in", in, "--this-update").trim());

    Assert.assertEquals("null", ok(null, "crl-info", "--in",
        CRL_DIR.resolve("no-crlnumber.crl").toString(), "--crlnumber").trim());
  }

  @Test
  public void pkcs12AndExportKeyCertPem() throws Exception {
    Path keyPem = file("key.pem");
    Path certPem = file("cert.pem");
    ok(null, "pkcs12", "--p12", ecP12.toString(), "--password", PWD,
        "--key-out", keyPem.toString(), "--cert-out", certPem.toString());

    String keyText = Files.readString(keyPem);
    Assert.assertTrue(keyText, keyText.startsWith("-----BEGIN PRIVATE KEY-----"));
    Assert.assertEquals(p12Cert(ecP12), X509Util.parseCert(certPem.toFile()));

    // export-keycert-pem: from one PEM file with key and certificate
    Path both = file("keycert.pem");
    Files.writeString(both, keyText + Files.readString(certPem));
    Path keyDer = file("key.der");
    Path certDer = file("cert.der");
    ok(null, "export-keycert-pem", both.toString(), keyDer.toString(), certDer.toString());
    Assert.assertArrayEquals(p12Key(ecP12).getEncoded(), Files.readAllBytes(keyDer));
    Assert.assertArrayEquals(p12Cert(ecP12).getEncoded(), Files.readAllBytes(certDer));

    assertFails("found no private key block", "export-keycert-pem", certPem.toString(),
        file("k.der").toString(), file("c.der").toString());
  }

  @Test
  public void updateCertP12() throws Exception {
    Path p12 = newP12("P256");
    X509Cert cert = p12Cert(p12);
    Path certFile = exportCert(p12);

    String out = ok(null, "update-cert-p12", "--p12", p12.toString(), "--password", PWD,
        "--cert", certFile.toString());
    Assert.assertTrue(out, out.contains("updated certificate"));
    Assert.assertEquals(cert, p12Cert(p12));

    // the certificate of another key is rejected, the keystore is unchanged
    byte[] before = Files.readAllBytes(p12);
    assertFails("do not match", "update-cert-p12", "--p12", p12.toString(), "--password", PWD,
        "--cert", exportCert(ecP12).toString());
    Assert.assertArrayEquals(before, Files.readAllBytes(p12));
  }

  @Test
  public void secretkeyP12() throws Exception {
    Path aes = file("aes.jceks");
    ok(null, "secretkey-p12", "--key-type", "AES", "--key-size", "256", "--password", PWD,
        "--out", aes.toString());
    Assert.assertEquals(32, jceksSecretKey(aes).getEncoded().length);

    Path des3 = file("des3.jceks");
    ok(null, "secretkey-p12", "--key-type", "DES3", "--password", PWD, "--out", des3.toString());
    Assert.assertEquals(24, jceksSecretKey(des3).getEncoded().length);

    assertFails("key-size is not specified", "secretkey-p12", "--key-type", "AES",
        "--password", PWD, "--out", file("aes2.jceks").toString());
  }

  @Test
  public void convertKeystore() throws Exception {
    // PKCS#12 -> JCEKS -> PKCS#12: same key and certificate
    Path jceks = file("conv.jceks");
    ok(null, "convert-keystore", "--in", ecP12.toString(), "--intype", "PKCS12",
        "--inpwd", PWD, "--out", jceks.toString(), "--outtype", "JCEKS", "--outpwd", "pwd2");
    KeyStore ks = KeyUtil.loadKeyStore("JCEKS", Files.newInputStream(jceks),
        "pwd2".toCharArray());
    String alias = Collections.list(ks.aliases()).get(0);
    Assert.assertTrue(ks.isKeyEntry(alias));
    Assert.assertArrayEquals(p12Key(ecP12).getEncoded(),
        ks.getKey(alias, "pwd2".toCharArray()).getEncoded());

    Path p12 = file("conv.p12");
    ok(null, "convert-keystore", "--in", jceks.toString(), "--intype", "JCEKS",
        "--inpwd", "pwd2", "--out", p12.toString(), "--outtype", "PKCS12", "--outpwd", PWD);
    Assert.assertArrayEquals(p12Key(ecP12).getEncoded(), p12Key(p12).getEncoded());
    Assert.assertEquals(p12Cert(ecP12), p12Cert(p12));

    // PKCS#12 -> PEM, unencrypted (NONE) and encrypted
    Path pem = file("conv.pem");
    ok(null, "convert-keystore", "--in", ecP12.toString(), "--intype", "PKCS12",
        "--inpwd", PWD, "--out", pem.toString(), "--outtype", "PEM", "--outpwd", "NONE");
    String text = Files.readString(pem);
    Assert.assertTrue(text, text.contains("-----BEGIN PRIVATE KEY-----"));
    Assert.assertTrue(text, text.contains("-----BEGIN CERTIFICATE-----"));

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
    for (String type : List.of("PKCS12", "JCEKS")) {
      Path ks = file("trust-new." + type.toLowerCase());
      ok(null, "import-cert", "--keystore", ks.toString(), "--type", type, "--password", PWD,
          "--cert", exportCert(ecP12) + "," + exportCert(rsaP12));
      List<X509Cert> certs = trustedCerts(ks, type);
      Assert.assertEquals(type, 2, certs.size());
      Assert.assertTrue(type, certs.contains(p12Cert(ecP12)));
      Assert.assertTrue(type, certs.contains(p12Cert(rsaP12)));
    }
  }

  @Test
  public void importCertExistingKeystore() throws Exception {
    X509Cert cert1 = p12Cert(ecP12);
    X509Cert cert2 = p12Cert(rsaP12);
    String cn = X509Util.getCommonName(cert1.subject());

    for (String type : List.of("PKCS12", "JCEKS")) {
      Path ks = file("trust." + type.toLowerCase());
      ok(null, "import-cert", "--keystore", ks.toString(), "--type", type, "--password", PWD,
          "--cert", exportCert(ecP12) + "," + exportCert(rsaP12));
      // existing keystore: further certificate, the replacement of the file is confirmed
      ok("yes\n", "import-cert", "--keystore", ks.toString(), "--type", type, "--password", PWD,
          "--cert", exportCert(edP12).toString());

      List<String> aliases = new ArrayList<>();
      List<X509Cert> certs = new ArrayList<>();
      if ("PKCS12".equals(type)) {
        Pkcs12KeyStore p12 = KeyUtil.loadPKCS12KeyStore(Files.newInputStream(ks),
            PWD.toCharArray());
        for (String alias : p12.aliases()) {
          aliases.add(alias);
          certs.add(new X509Cert(p12.getX509Certificate(alias)));
        }
      } else {
        KeyStore jks = KeyUtil.loadKeyStore(type, Files.newInputStream(ks), PWD.toCharArray());
        for (String alias : Collections.list(jks.aliases())) {
          aliases.add(alias);
          certs.add(X509Util.parseCert(jks.getCertificate(alias).getEncoded()));
        }
      }

      Collections.sort(aliases);
      if (cn.equals(X509Util.getCommonName(cert2.subject()))) {
        // same common name: aliases CN, CN-2, CN-3
        Assert.assertEquals(List.of(cn.toLowerCase(), cn.toLowerCase() + "-2",
            cn.toLowerCase() + "-3"), lower(aliases));
      }
      Assert.assertEquals(3, certs.size());
      Assert.assertTrue(certs.contains(cert1));
      Assert.assertTrue(certs.contains(cert2));
      Assert.assertTrue(certs.contains(p12Cert(edP12)));
    }
  }

  @Test
  public void exportCertP7mAndEst() throws Exception {
    X509Cert cert = p12Cert(ecP12);
    byte[] p7m = certsOnly(cert);
    Path p7mFile = file("certs.p7m");
    Files.write(p7mFile, p7m);

    Path certOut = file("p7m-cert.pem");
    ok(null, "export-cert-p7m", "--outform", "pem", p7mFile.toString(), certOut.toString());
    Assert.assertEquals(cert, X509Util.parseCert(certOut.toFile()));

    // EST serverkeygen response (RFC 7030 4.4.2, RFC 8951: parts base64-encoded)
    byte[] key = p12Key(ecP12).getEncoded();
    String boundary = "est-boundary";
    String resp = "--" + boundary + "\r\n"
        + "Content-Type: application/pkcs8\r\n"
        + "Content-Transfer-Encoding: base64\r\n\r\n"
        + Base64.encodeToString(key, true) + "\r\n"
        + "--" + boundary + "\r\n"
        + "Content-Type: application/pkcs7-mime; smime-type=certs-only\r\n"
        + "Content-Transfer-Encoding: base64\r\n\r\n"
        + Base64.encodeToString(p7m, true) + "\r\n"
        + "--" + boundary + "--\r\n";
    Path estFile = file("est-resp.txt");
    Files.writeString(estFile, resp);

    Path keyOut = file("est-key.der");
    Path estCertOut = file("est-cert.der");
    ok(null, "export-keycert-est", estFile.toString(), keyOut.toString(),
        estCertOut.toString());
    Assert.assertArrayEquals(key, Files.readAllBytes(keyOut));
    Assert.assertArrayEquals(cert.getEncoded(), Files.readAllBytes(estCertOut));
  }

  // ----- CSR -----

  @Test
  public void csrP12WithKemChallenge() throws Exception {
    String[][] cases = {{"MLKEM768", "hmacWithSHA256"}, {"X25519", "hmacWithSHA384"},
        {"P256", "hmacWithSHA512"}, {"MLKEM768-X25519", "hmacWithSHA256"}};
    for (String[] c : cases) {
      Path p12 = newP12(c[0]);
      Path pubkey = file("kemc.req");
      ok(null, "export-pubkey-p12", "--p12", p12.toString(), "--password", PWD,
          "--out", pubkey.toString());
      byte[] request = Files.readAllBytes(pubkey);
      SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromEncoded(request);
      Assert.assertEquals(c[0], p12Cert(p12).subjectPublicKeyInfo(), spki);

      // the server
      byte[] keyId = HashAlgo.SHA256.hash(request);
      byte[] serverId = new byte[32];
      new SecureRandom().nextBytes(serverId);
      SecretWithEncap encap = KemPop.encapsulate(KeySpec.ofPublicKey(spki),
          SubjectPublicKeyInfoVariant.ofX509(spki));
      byte[] chall = new C509KemChall(keyId, serverId, encap.encap(), 300L).getEncoded();

      // the challenge as in the HTTP response (base64) and binary
      for (boolean base64 : new boolean[]{true, false}) {
        Path challFile = file("kemc.resp");
        Files.write(challFile, base64 ? Base64.encodeToByte(chall) : chall);
        Path csrFile = file("kem.csr");
        ok(null, "csr-p12", "--p12", p12.toString(), "--password", PWD,
            "--kem-challenge", challFile.toString(), "--kem-mac", c[1],
            "--subject", "CN=kemc.example.org,O=myorg,C=DE", "--out", csrFile.toString());

        X509CertificationRequest csr = X509CertificationRequest.fromEncoded(
            CertUtil.toRawEncoded(Files.readAllBytes(csrFile)));
        SubjectPublicKeyInfo ref = csr.getSubjectPKInfo();
        Assert.assertEquals(XipkiOIDs.id_alg_kemKeyRef, ref.getAlgorithm().getAlgorithm());
        Assert.assertNull(ref.getAlgorithm().getParameters());
        Assert.assertArrayEquals(keyId, ref.subjectPublicKey());

        Attribute nonceAttr = csr.getFirstAttribute(AttributeOIDs.id_cmc_senderNonce);
        Assert.assertNotNull(c[0], nonceAttr);
        Assert.assertEquals(1, nonceAttr.getAttrValues().size());
        byte[] nonce = nonceAttr.getAttrValues().getOctetStringAt(0).getOctets();
        Assert.assertEquals(32, nonce.length);

        SignAlgo macAlg = KemPop.macAlgorithm(csr.getSignatureAlgorithm());
        Assert.assertNotNull(c[1], macAlg);
        Assert.assertEquals(c[1], SignAlgo.valueOf("HMAC_SHA" + c[1].substring(11)), macAlg);
        byte[] expected = KemPop.mac(macAlg, encap.secret(), KemPop.macData(keyId, serverId,
            nonce, encap.encap(), csr.getCertificationRequestInfo().getEncoded()));
        Assert.assertArrayEquals(c[0], expected, csr.signature());
      }
    }
  }

  @Test
  public void csrP12KemChallengeOfOtherKeyIsRejected() throws Exception {
    Path p12 = newP12("X25519");
    Path other = newP12("X25519");
    Path pubkey = file("kemc.req");
    ok(null, "export-pubkey-p12", "--p12", other.toString(), "--password", PWD,
        "--out", pubkey.toString());
    byte[] request = Files.readAllBytes(pubkey);
    SecretWithEncap encap = KemPop.encapsulate(KeySpec.X25519,
        SubjectPublicKeyInfoVariant.ofX509(SubjectPublicKeyInfo.fromEncoded(request)));
    Path challFile = file("kemc.resp");
    Files.write(challFile, new C509KemChall(HashAlgo.SHA256.hash(request), new byte[32],
        encap.encap(), null).getEncoded());
    assertFails("not issued for the key", "csr-p12", "--p12", p12.toString(),
        "--password", PWD, "--kem-challenge", challFile.toString(),
        "--subject", "CN=kemc.example.org", "--out", file("kem.csr").toString());
  }

  @Test
  public void csrP12WithExtensions() throws Exception {
    Path csrFile = file("ext.csr");
    ok(null, "csr-p12", "--p12", ecP12.toString(), "--password", PWD,
        "--subject", "CN=csr1,O=myorg,C=DE", "--san", "[2]www.example.org",
        "--keyusage", "digitalSignature", "--ext-keyusage", "serverAuth",
        "-c", "challenge-1", "--out", csrFile.toString());

    X509CertificationRequest csr = X509Util.parseCsr(csrFile.toFile());
    Assert.assertEquals(new X500Name("CN=csr1,O=myorg,C=DE"), csr.getSubject());
    Assert.assertEquals("challenge-1", csr.challengePassword());
    Extensions extns = csr.getExtensionRequest();
    Assert.assertNotNull("extensionRequest", extns);
    Assert.assertTrue(extns.getExtension(ExtensionOIDs.subjectAlternativeName)
        .getSubjectAlternativeName().toString().contains("www.example.org"));
    Assert.assertNotNull("keyUsage", extns.getExtension(ExtensionOIDs.keyUsage));
    Assert.assertNotNull("extendedKeyUsage", extns.getExtension(ExtensionOIDs.extendedKeyUsage));
    Assert.assertArrayEquals(p12Cert(ecP12).subjectPublicKeyInfo().getEncoded(),
        csr.getSubjectPKInfo().getEncoded());

    assertPopValid(csrFile, true);
  }

  @Test
  public void csrP12OfKeyTypes() throws Exception {
    for (Path p12 : List.of(ecP12, rsaP12, edP12, mldsaP12)) {
      Path csrFile = file("key.csr");
      ok(null, "csr-p12", "--p12", p12.toString(), "--password", PWD,
          "--subject", "CN=key-types", "--outform", "pem", "--out", csrFile.toString());
      Assert.assertTrue(Files.readString(csrFile).startsWith(
          "-----BEGIN CERTIFICATE REQUEST-----"));
      assertPopValid(csrFile, true);
    }
  }

  @Test
  public void csrP12RsaPss() throws Exception {
    Path csrFile = file("pss.csr");
    ok(null, "csr-p12", "--p12", rsaP12.toString(), "--password", PWD, "--rsa-pss",
        "--subject", "CN=pss", "--out", csrFile.toString());
    X509CertificationRequest csr = X509Util.parseCsr(csrFile.toFile());
    Assert.assertTrue(
        SignAlgo.ofAlgorithmIdentifier(csr.getSignatureAlgorithm()).isRSAPSSSigAlgo());
    assertPopValid(csrFile, true);
  }

  @Test
  public void csrP12SubjectFromCertificate() throws Exception {
    X509Cert cert = p12Cert(ecP12);

    // no subject: the subject of the certificate of the signer
    Path csrFile = file("nosubj.csr");
    ok(null, "csr-p12", "--p12", ecP12.toString(), "--password", PWD,
        "--out", csrFile.toString());
    Assert.assertEquals(cert.subject(), X509Util.parseCsr(csrFile.toFile()).getSubject());

    // --cert: subject (and extensions) of the given certificate
    Path csrFile2 = file("cert.csr");
    ok(null, "csr-p12", "--p12", ecP12.toString(), "--password", PWD,
        "--cert", exportCert(ecP12).toString(), "--out", csrFile2.toString());
    Assert.assertEquals(cert.subject(), X509Util.parseCsr(csrFile2.toFile()).getSubject());
    assertPopValid(csrFile2, true);

    // --cert with the certificate of another key is rejected
    assertFails("differs from certificate", "csr-p12", "--p12", ecP12.toString(),
        "--password", PWD, "--cert", exportCert(rsaP12).toString(),
        "--out", file("x.csr").toString());
    assertFails("maximal one of cert and old-cert", "csr-p12", "--p12", ecP12.toString(),
        "--password", PWD, "--cert", exportCert(ecP12).toString(),
        "--old-cert", exportCert(ecP12).toString(), "--out", file("y.csr").toString());
  }

  @Test
  public void csrP12WithOldCert() throws Exception {
    X509Cert cert = p12Cert(ecP12);
    Path csrFile = file("old.csr");
    ok(null, "csr-p12", "--p12", ecP12.toString(), "--password", PWD,
        "--old-cert", exportCert(ecP12).toString(), "--subject", "CN=new-subject",
        "--out", csrFile.toString());

    // RFC 8295 / EST: subject of the old certificate, the new subject in ChangeSubjectName
    X509CertificationRequest csr = X509Util.parseCsr(csrFile.toFile());
    Assert.assertEquals(cert.subject(), csr.getSubject());
    Attribute attr = csr.getOnlyAttribute(AttributeOIDs.id_cmc_changeSubjectName);
    Assert.assertNotNull("changeSubjectName", attr);
    ChangeSubjectName change = attr.getChangeSubjectName();
    Assert.assertEquals(new X500Name("CN=new-subject"), change.getSubject());
    assertPopValid(csrFile, true);
  }

  @Test
  public void validateCsrDetectsModifiedCsr() throws Exception {
    Path csrFile = file("mod.csr");
    ok(null, "csr-p12", "--p12", ecP12.toString(), "--password", PWD,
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
    for (String keyspec : List.of("P256", "RSA2048", "ED25519", "MLDSA44")) {
      String label = "k-" + keyspec.toLowerCase() + "-" + COUNTER.incrementAndGet();
      String out = ok(null, "keypair-p11", "--keyspec", keyspec, "--label", label);
      Assert.assertTrue(out, out.contains("generated " + keyspec + " key"));
      Assert.assertEquals("true", ok(null, "object-exists-p11", "--label", label).trim());

      Path csrFile = file("p11.csr");
      ok(null, "csr-p11", "--label", label, "--subject", "CN=" + label,
          "--out", csrFile.toString());
      Assert.assertEquals(new X500Name("CN=" + label),
          X509Util.parseCsr(csrFile.toFile()).getSubject());
      assertPopValid(csrFile, true);

      out = ok(null, "delete-key-p11", "--label", label, "-f");
      Assert.assertTrue(out, out.contains("deleted identity"));
      Assert.assertEquals("false", ok(null, "object-exists-p11", "--label", label).trim());
    }
  }

  @Test
  public void keypairP11WithId() throws Exception {
    String label = "k-id-" + COUNTER.incrementAndGet();
    ok(null, "keypair-p11", "--keyspec", "P256", "--label", label, "--id", "0a0b0c0d");
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--id", "0a0b0c0d").trim());
    ok(null, "delete-key-p11", "--id", "0a0b0c0d", "-f");
    Assert.assertEquals("false", ok(null, "object-exists-p11", "--label", label).trim());

    Assert.assertTrue(ok(null, "delete-key-p11", "--label", "no-such-key", "-f")
        .contains("unknown identity"));
  }

  @Test
  public void keypairP11Composite() throws Exception {
    String core = "k-comp-" + COUNTER.incrementAndGet();
    String label = P11CompositeKey.COMPOSITE_LABEL_PREFIX + core;
    String out = ok(null, "keypair-p11", "--keyspec", "MLDSA44_P256", "--label", label);
    Assert.assertTrue(out, out.contains("PQC key of MLDSA44_P256"));
    Assert.assertTrue(out, out.contains("Trad key of MLDSA44_P256"));
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label",
        P11CompositeKey.COMP_PQC_LABEL_PREFIX + core).trim());
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label",
        P11CompositeKey.COMP_TRAD_LABEL_PREFIX + core).trim());

    Path csrFile = file("comp.csr");
    ok(null, "csr-p11", "--label", label, "--subject", "CN=" + core,
        "--out", csrFile.toString());
    assertPopValid(csrFile, true);

    ok(null, "delete-key-p11", "--label", label, "-f");
    Assert.assertEquals("false", ok(null, "object-exists-p11", "--label",
        P11CompositeKey.COMP_PQC_LABEL_PREFIX + core).trim());
    Assert.assertEquals("false", ok(null, "object-exists-p11", "--label",
        P11CompositeKey.COMP_TRAD_LABEL_PREFIX + core).trim());

    assertFails("id is not allowed for composite keypair", "keypair-p11",
        "--keyspec", "MLDSA44_P256", "--label", label, "--id", "01");
  }

  @Test
  public void secretkeyP11() throws Exception {
    String label = "s-aes-" + COUNTER.incrementAndGet();
    String out = ok(null, "secretkey-p11", "--key-type", "AES", "--key-size", "256",
        "--label", label);
    Assert.assertTrue(out, out.contains("generated AES key"));
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label", label).trim());

    out = ok(null, "delete-objects-p11", "--label", label, "-f");
    Assert.assertTrue(out, out.contains("deleted 1 objects"));
    Assert.assertEquals("false", ok(null, "object-exists-p11", "--label", label).trim());

    assertFails("not multiple of 8", "secretkey-p11", "--key-type", "AES", "--key-size", "255",
        "--label", "s-x");
    assertFails("key-size is not specified", "secretkey-p11", "--key-type", "AES",
        "--label", "s-y");
    assertFails("invalid keyType", "secretkey-p11", "--key-type", "NOSUCH", "--key-size", "128",
        "--label", "s-z");
  }

  @Test
  public void importSecretkeyP11() throws Exception {
    Path aes = newJceksAesKey(16);
    String label = "s-imp-" + COUNTER.incrementAndGet();
    String out = ok(null, "import-secretkey-p11", "--key-type", "AES",
        "--keystore", aes.toString(), "--password", PWD, "--label", label);
    Assert.assertTrue(out, out.contains("imported AES key"));
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label", label).trim());
    ok(null, "delete-objects-p11", "--label", label, "-f");
  }

  @Test
  public void tokenInfoP11() throws Exception {
    String out = ok(null, "token-info-p11");
    Assert.assertTrue(out, out.contains("module: default"));
    Assert.assertTrue(out, out.contains("slot[0]"));

    String label = "k-info-" + COUNTER.incrementAndGet();
    ok(null, "keypair-p11", "--keyspec", "P256", "--label", label);
    out = ok(null, "token-info-p11", "--slot", "0");
    Assert.assertTrue(out, out.contains(label));
    ok(null, "delete-key-p11", "--label", label, "-f");

    assertFails("module nosuch is not defined", "token-info-p11", "--module", "nosuch");
  }

  @Test
  public void deleteKeyP11NotConfirmed() throws Exception {
    // without --force: the deletion must be confirmed (3 times); "no" keeps the key
    String label = "k-keep-" + COUNTER.incrementAndGet();
    ok(null, "keypair-p11", "--keyspec", "P256", "--label", label);
    ok("no\n", "delete-key-p11", "--label", label);
    Assert.assertEquals("true", ok(null, "object-exists-p11", "--label", label).trim());
    ok(null, "delete-key-p11", "--label", label, "-f");
  }

  @Test
  public void deleteKeyP11Confirmed() throws Exception {
    String label = "k-confirm-" + COUNTER.incrementAndGet();
    ok(null, "keypair-p11", "--keyspec", "P256", "--label", label);
    ok("yes\nyes\nyes\n", "delete-key-p11", "--label", label);
    Assert.assertEquals("false", ok(null, "object-exists-p11", "--label", label).trim());
  }

  @Test
  public void deleteAllObjectsP11ConfirmedThreeTimes() throws Exception {
    // the prompt is answered three times with "yes"; uses the last slot, kept for this test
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
    Assert.assertTrue(ok(null, "crypto-info", "--class").trim().contains("."));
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
    ok(null, "keypair-p12", "--keyspec", keyspec, "--password", PWD, "--out", p12.toString());
    return p12;
  }

  private static Path exportCert(Path p12) throws Exception {
    Path der = file("exported.der");
    ok(null, "export-cert-p12", "--p12", p12.toString(), "--password", PWD,
        "--out", der.toString());
    return der;
  }

  private static X509Cert p12Cert(Path p12) throws Exception {
    Pkcs12KeyStore ks = loadP12(p12);
    for (String alias : ks.aliases()) {
      if (ks.isKeyEntry(alias)) {
        return new X509Cert(ks.getX509Certificate(alias));
      }
    }
    throw new AssertionError("no key entry in " + p12);
  }

  private static PrivateKeyInfo p12Key(Path p12) throws Exception {
    Pkcs12KeyStore ks = loadP12(p12);
    for (String alias : ks.aliases()) {
      if (ks.isKeyEntry(alias)) {
        return ks.getKey(alias);
      }
    }
    throw new AssertionError("no key entry in " + p12);
  }

  private static Pkcs12KeyStore loadP12(Path p12) throws Exception {
    try (InputStream in = Files.newInputStream(p12)) {
      return KeyUtil.loadPKCS12KeyStore(in, PWD.toCharArray());
    }
  }

  /** A JCEKS keystore (password {@link #PWD}) with a random AES key. */
  private static Path newJceksAesKey(int keyLen) throws Exception {
    byte[] value = new byte[keyLen];
    new java.security.SecureRandom().nextBytes(value);
    KeyStore ks = KeyUtil.loadKeyStore("JCEKS", null, null);
    ks.setKeyEntry("aes", new javax.crypto.spec.SecretKeySpec(value, "AES"),
        PWD.toCharArray(), null);
    Path file = file("aes.jceks");
    try (java.io.OutputStream out = Files.newOutputStream(file)) {
      ks.store(out, PWD.toCharArray());
    }
    return file;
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

  /** CMS SignedData without signers, with the certificates (as EST /cacerts). */
  private static byte[] certsOnly(X509Cert... certs) throws Exception {
    List<CertificateChoice> list = new ArrayList<>();
    for (X509Cert cert : certs) {
      list.add(CertificateChoice.ofCertificate(X509Certificate.fromEncoded(cert.getEncoded())));
    }
    SignedData sd = new SignedData(new AlgorithmIdentifier.Set0(),
        new ContentInfo(CmsOIDs.data, null), new CertificateChoice.Set0(list),
        new RevocationInfoChoice.Set0(), new SignerInfos());
    return ContentInfo.build(CmsOIDs.signedData, sd).getEncoded(Asn1Encoding.DER);
  }

  private static List<X509Cert> trustedCerts(Path ks, String type) throws Exception {
    List<X509Cert> certs = new ArrayList<>();
    if ("PKCS12".equals(type)) {
      Pkcs12KeyStore p12 = KeyUtil.loadPKCS12KeyStore(Files.newInputStream(ks),
          PWD.toCharArray());
      for (String alias : p12.aliases()) {
        certs.add(new X509Cert(p12.getX509Certificate(alias)));
      }
    } else {
      KeyStore jks = KeyUtil.loadKeyStore(type, Files.newInputStream(ks), PWD.toCharArray());
      for (String alias : Collections.list(jks.aliases())) {
        certs.add(X509Util.parseCert(jks.getCertificate(alias).getEncoded()));
      }
    }
    return certs;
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

  private static List<String> lower(List<String> list) {
    List<String> ret = new ArrayList<>(list.size());
    for (String s : list) {
      ret.add(s.toLowerCase());
    }
    return ret;
  }

  /** A new file (not existing: an existing file would be confirmed on stdin) in the work dir. */
  /**
   * The certificate format: X.509 by default, C509 with --c509 for the commands generating
   * certificates and CSRs; the other commands detect the format of their input.
   */
  @Test
  public void certFormats() throws Exception {
    Path x509P12 = file("fmt-x509.p12");
    ok(null, "keypair-p12", "--keyspec", "P256", "--password", PWD, "--out", x509P12.toString());
    Path c509P12 = file("fmt-c509.p12");
    ok(null, "keypair-p12", "--c509", "--keyspec", "P256", "--password", PWD,
        "--out", c509P12.toString());

    Pkcs12KeyStore ks = KeyUtil.loadPKCS12KeyStore(Files.readAllBytes(x509P12), PWD.toCharArray());
    Assert.assertNotNull("X.509 certificate", ks.getX509Certificate("main"));
    Assert.assertNull("no C509 certificate", ks.getC509Certificate("main"));
    ks = KeyUtil.loadPKCS12KeyStore(Files.readAllBytes(c509P12), PWD.toCharArray());
    Assert.assertNotNull("C509 certificate", ks.getC509Certificate("main"));
    Assert.assertNull("no X.509 certificate", ks.getX509Certificate("main"));

    // export-cert-p12 and cert-info: the format of the keystore / certificate
    Path x509Cert = file("fmt-x509.der");
    ok(null, "export-cert-p12", "--p12", x509P12.toString(), "--password", PWD,
        "--out", x509Cert.toString());
    Assert.assertTrue("DER", isDer(Files.readAllBytes(x509Cert)));
    Path c509Cert = file("fmt-c509.cbor");
    ok(null, "export-cert-p12", "--p12", c509P12.toString(), "--password", PWD,
        "--out", c509Cert.toString());
    Assert.assertFalse("CBOR", isDer(Files.readAllBytes(c509Cert)));
    Path c509Pem = file("fmt-c509.pem");
    ok(null, "export-cert-p12", "--p12", c509P12.toString(), "--password", PWD,
        "--outform", "pem", "--out", c509Pem.toString());
    Assert.assertTrue(Files.readString(c509Pem).startsWith("-----BEGIN C509 CERTIFICATE-----"));
    Assert.assertFalse(ok(null, "cert-info", "--in", x509Cert.toString(), "--subject").isBlank());
    Assert.assertFalse(ok(null, "cert-info", "--in", c509Cert.toString(), "--subject").isBlank());

    // csr-p12: PKCS#10 by default, C509 with --c509; validate-csr detects the format
    Path p10 = file("fmt.p10");
    ok(null, "csr-p12", "--p12", x509P12.toString(), "--password", PWD, "--subject", "CN=fmt",
        "--out", p10.toString());
    Assert.assertTrue("PKCS#10", isDer(Files.readAllBytes(p10)));
    Path c509Csr = file("fmt-c509.csr");
    ok(null, "csr-p12", "--c509", "--p12", c509P12.toString(), "--password", PWD,
        "--subject", "CN=fmt", "--out", c509Csr.toString());
    Assert.assertFalse("C509 CSR", isDer(Files.readAllBytes(c509Csr)));
    Assert.assertTrue(ok(null, "validate-csr", "--csr", p10.toString()).contains("POP is valid"));
    Assert.assertTrue(ok(null, "validate-csr", "--csr", c509Csr.toString())
        .contains("POP is valid"));

    // a C509 certificate can be imported only to a PKCS#12 keystore
    assertFails("can be imported only to a PKCS#12 keystore", "import-cert",
        "--keystore", file("fmt.jks").toString(), "--type", "JKS", "--password", PWD,
        "--cert", c509Cert.toString());
    Path p12 = file("fmt-import.p12");
    ok(null, "import-cert", "--keystore", p12.toString(), "--type", "PKCS12", "--password", PWD,
        "--cert", c509Cert.toString());
    ks = KeyUtil.loadPKCS12KeyStore(Files.readAllBytes(p12), PWD.toCharArray());
    Assert.assertEquals(1, ks.aliases().size());
    Assert.assertNotNull(ks.getC509Certificate(ks.aliases().iterator().next()));
  }

  private static boolean isDer(byte[] encoded) {
    return encoded.length > 0 && (encoded[0] & 0xFF) == 0x30;
  }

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
