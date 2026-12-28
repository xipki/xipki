// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.security;

import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.pkcs12.KeyStoreWrapper;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.shell.Completion;
import org.xipki.shell.Sensitive;
import org.xipki.shell.completer.FilePathCompleter;
import org.xipki.shell.xi.Completers;
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.password.PasswordResolverException;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Actions for PKCS#12 security.
 *
 * @author Lijun Liao (xipki)
 */
public class P12Commands {
  @Command(name = "secretkey-p12", description = "generate secret key in JCEKS keystore",
      mixinStandardHelpOptions = true)
  static class SecretkeyP12Command extends XiShellBaseCommand {

    @Option(names = "--key-type", required = true, description = "keytype, e.g. AES, DES3, SM4")
    @Completion(SecurityCompleters.SecretKeyTypeCompleter.class)
    private String keyType;

    @Option(names = "--key-size", description = "keysize in bit")
    private Integer keysize;

    @Option(names = {"--out", "-o"}, required = true, description = "where to save the key")
    @Completion(FilePathCompleter.class)
    private String keyOutFile;

    @Option(names = "--password", description = "password of the keystore file")
    @Sensitive
    private String passwordHint;

    @Override
    public void run() {
      try {
        if (keysize == null) {
          if ("DES3".equalsIgnoreCase(keyType)) {
            keysize = 192;
          } else if ("SM4".equalsIgnoreCase(keyType)) {
            keysize = 128;
          } else {
            throw new IllegalArgumentException("key-size is not specified");
          }
        }

        KeyStoreWrapper key = KeyUtil.generateSecretKey(
            keyType.toUpperCase(), keysize, getKeyGenParameters(passwordHint, null));
        saveVerbose("saved keystore to file", keyOutFile,
            Args.notNull(key, "key").keystore());
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "export-cert-p12", description = "export certificate from PKCS#12 keystore",
      mixinStandardHelpOptions = true)
  static class ExportCertP12Command extends XiShellBaseCommand {

    @Option(names = "--outform", description = "output format of the certificate")
    @Completion(Completers.OutformCompleter.class)
    private String outform = "der";

    @Option(names = "--p12", required = true, description = "PKCS#12 keystore file")
    @Completion(FilePathCompleter.class)
    private String p12File;

    @Option(names = "--password", description = "password of the PKCS#12 file")
    @Sensitive
    private String passwordHint;

    @Option(names = {"--out", "-o"}, required = true, description = "where to save the certificate")
    @Completion(FilePathCompleter.class)
    private String outFile;

    @Override
    public void run() {
      try {
        Pkcs12KeyStore ks = getInKeyStore(p12File, passwordHint);
        String keyname = null;
        Set<String> aliases = ks.aliases();
        for (String alias : aliases) {
          if (ks.isKeyEntry(alias)) {
            keyname = alias;
            break;
          }
        }

        if (keyname == null) {
          throw new IOException("could not find private key");
        }

        // the certificate in the keystore, C509 or X.509
        CertVariant cert = ks.getCertificate(keyname);
        if (cert == null) {
          throw new IOException("found no certificate for the key " + keyname);
        }
        saveVerbose("saved certificate to file", outFile, encodeCert(cert, outform));
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "export-pubkey-p12", description = "export public key from PKCS#12 keystore",
      mixinStandardHelpOptions = true)
  static class ExportPubkeyP12Command extends XiShellBaseCommand {

    @Option(names = "--p12", required = true, description = "PKCS#12 keystore file")
    @Completion(FilePathCompleter.class)
    private String p12File;

    @Option(names = "--password", description = "password of the PKCS#12 file")
    @Sensitive
    private String passwordHint;

    @Option(names = "--c509", description = "save the C509SubjectPublicKeyInfo (e.g. for the "
        + "EST operation kemc) instead of the X.509 SubjectPublicKeyInfo")
    private boolean c509;

    @Option(names = {"--out", "-o"}, required = true, description = "where to save the public key")
    @Completion(FilePathCompleter.class)
    private String outFile;

    @Override
    public void run() {
      try {
        Pkcs12KeyStore ks = getInKeyStore(p12File, passwordHint);
        String keyname = null;
        for (String alias : ks.aliases()) {
          if (ks.isKeyEntry(alias)) {
            keyname = alias;
            break;
          }
        }

        if (keyname == null) {
          throw new IOException("could not find private key");
        }

        CertVariant cert = ks.getCertificate(keyname);
        if (cert == null) {
          throw new IOException("found no certificate for the key " + keyname);
        }

        byte[] encoded;
        if (c509) {
          encoded = cert.hasC509() ? cert.c509().subjectPublicKeyInfo().getEncoded()
              : C509SubjectPublicKeyInfo.fromSubjectPublicKeyInfo(
                  cert.x509().subjectPublicKeyInfo()).getEncoded();
        } else {
          encoded = cert.hasX509() ? cert.x509().subjectPublicKeyInfo().getEncoded()
              : cert.c509().subjectPublicKeyInfo().toX509SubjectPublicKey().getEncoded();
        }
        saveVerbose("saved public key to file", outFile, encoded);
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "update-cert-p12",
      description = "update certificate in PKCS#12 keystore", mixinStandardHelpOptions = true)
  static class UpdateCertP12Command extends XiShellBaseCommand {

    @Option(names = "--p12", required = true, description = "PKCS#12 keystore file")
    @Completion(FilePathCompleter.class)
    private String p12File;

    @Option(names = "--password", description = "password of the PKCS#12 file")
    @Sensitive
    private String passwordHint;

    @Option(names = "--cert", required = true, description = "certificate file")
    @Completion(FilePathCompleter.class)
    private String certFile;

    @Option(names = "--ca-cert", split = ",", description = "CA certificate files")
    @Completion(FilePathCompleter.class)
    private Set<String> caCertFiles;

    @Override
    public void run() {
      try {
        Pkcs12KeyStore inKs = getInKeyStore(p12File, passwordHint);
        char[] pwd = SecurityCommands.resolveP12Password(passwordHint);
        CertVariant newCert = CertUtil.parseCert(new File(certFile));
        assertMatch(inKs, newCert, pwd);

        String keyname = null;
        Set<String> aliases = inKs.aliases();
        for (String alias : aliases) {
          if (inKs.isKeyEntry(alias)) {
            keyname = alias;
            break;
          }
        }

        if (keyname == null) {
          throw new IOException("could not find private key");
        }

        PrivateKeyInfo key = inKs.getKey(keyname);
        Set<CertVariant> caCerts = new HashSet<>();
        if (caCertFiles != null) {
          for (String caCertFile : caCertFiles) {
            CertVariant caCert = CertUtil.parseCert(new File(caCertFile));
            if (caCert.hasC509() != newCert.hasC509()) {
              throw new IOException("the CA certificate " + caCertFile
                  + " does not have the format of the certificate");
            }
            caCerts.add(caCert);
          }
        }
        CertVariant[] certChain = CertUtil.buildCertPath(newCert, caCerts);

        Pkcs12KeyStore outKs = KeyUtil.loadPKCS12KeyStore((byte[]) null, null);
        aliases = inKs.aliases();
        for (String alias : aliases) {
          if (alias.equalsIgnoreCase(keyname)) {
            outKs.setKeyEntry(keyname, key, Arrays.asList(certChain));
          } else if (inKs.isKeyEntry(alias)) {
            // the other entries keep their format
            outKs.setKeyEntry(alias, inKs.getKey(alias), inKs.getCertificateChain(alias));
          } else {
            outKs.setCertificateEntry(alias, inKs.getCertificate(alias));
          }
        }

        try (OutputStream out = Files.newOutputStream(Paths.get(IoUtil.expandFilepath(p12File)))) {
          outKs.store(out, pwd);
          println("updated certificate");
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private void assertMatch(Pkcs12KeyStore ks, CertVariant cert, char[] password)
        throws Exception {
      // the public key of the key entry, read in the format of its certificate
      byte[] expectedEncoded = KeypairWithCert.fromKeystore(ks, null, password, null)
                                .publicKey().getEncoded();
      byte[] encoded = cert.publicKey().getEncoded();
      if (!Arrays.equals(expectedEncoded, encoded)) {
        throw new IOException("the certificate and private key do not match");
      }
    }
  }

  @Command(name = "keypair-p12", description = "generate keypair in PKCS#12 keystore",
      mixinStandardHelpOptions = true)
  static class KeypairP12Command extends XiShellBaseCommand {

    @Option(names = "--keyspec", required = true, description = "key spec")
    @Completion(SecurityCompleters.KeySpecCompleter.class)
    private String keyspecStr;

    @Option(names = "--unsigned", description = "whether to use empty signature in certificate")
    private Boolean unsigned;

    @Option(names = {"--out", "-o"}, required = true, description = "where to save the key")
    @Completion(FilePathCompleter.class)
    private String keyOutFile;

    @Option(names = "--password", description = "password of the keystore file")
    @Sensitive
    private String passwordHint;

    @Option(names = "--c509", description = "the self-signed certificate in the keystore is "
        + "a C509 certificate instead of an X.509 certificate")
    private boolean c509;

    @Override
    public void run() {
      try {
        KeySpec keySpec = KeySpec.ofKeySpec(keyspecStr);
        KeystoreGenerationParameters keyGenParams = getKeyGenParameters(passwordHint, unsigned);
        byte[] keystore = c509
            ? Args.notNull(KeyUtil.generateC509KeyPair3(keySpec, keyGenParams), "keypair")
                .keystore()
            : Args.notNull(KeyUtil.generateX509KeyPair3(keySpec, keyGenParams), "keypair")
                .keystore();
        saveVerbose("saved PKCS#12 keystore to file", keyOutFile, keystore);
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "pkcs12", description = "export PKCS#12 key store like openssl pkcs12",
      mixinStandardHelpOptions = true)
  static class Pkcs12Command extends XiShellBaseCommand {

    @Option(names = "--p12", required = true, description = "PKCS#12 keystore file")
    @Completion(FilePathCompleter.class)
    private String p12File;

    @Option(names = "--password", description = "password of the PKCS#12 file")
    @Sensitive
    private String passwordHint;

    @Option(names = "--key-out", required = true, description = "where to save the key")
    @Completion(FilePathCompleter.class)
    private String keyOutFile;

    @Option(names = "--cert-out", required = true, description = "where to save the certificate")
    @Completion(FilePathCompleter.class)
    private String certOutFile;

    @Override
    public void run() {
      try {
        char[] password = SecurityCommands.resolveP12Password(passwordHint);
        Pkcs12KeyStore ks = getInKeyStore(p12File, passwordHint);
        // the format of the certificate in the keystore: C509 or X.509
        KeypairWithCert kp = KeypairWithCert.fromKeystore(ks, null, password, null);
        IoUtil.save(keyOutFile,
            PemEncoder.encode(kp.getKey().getEncoded(), PemEncoder.PemLabel.PRIVATE_KEY));
        IoUtil.save(certOutFile, kp.certChain()[0].pemEncode());
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  /**
   * Returns the alias of the first key entry, or null if the keystore has no key.
   */
  static String firstKeyAlias(Pkcs12KeyStore ks) {
    for (String alias : ks.aliases()) {
      if (ks.isKeyEntry(alias)) {
        return alias;
      }
    }
    return null;
  }

  static Pkcs12KeyStore getInKeyStore(String p12File, String passwordHint)
      throws IOException, XiSecurityException, PasswordResolverException {
    try (InputStream in = Files.newInputStream(Paths.get(IoUtil.expandFilepath(p12File)))) {
      return KeyUtil.loadPKCS12KeyStore(in, SecurityCommands.resolveP12Password(passwordHint));
    }
  }

  static KeystoreGenerationParameters getKeyGenParameters(String passwordHint, Boolean unsigned)
      throws IOException, PasswordResolverException {
    char[] pwd = SecurityCommands.resolveP12Password(passwordHint);
    KeystoreGenerationParameters params = new KeystoreGenerationParameters(pwd);
    if (unsigned != null) {
      params.setUnsigned(unsigned);
    }
    return params;
  }

}
