// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.pkcs12;

import org.xipki.codec.Base64;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.crypto.core.EcCurveEnum;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.sign.SignerFactory;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.password.PasswordResolverException;
import org.xipki.util.password.Passwords;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * P12 Signer Factory.
 *
 * @author Lijun Liao (xipki)
 */
public class P12SignerFactory implements SignerFactory {

  private static final String TYPE_PKCS12 = "pkcs12";
  private static final String TYPE_JCEKS = "jceks";

  private static final Set<String> types = Set.of(TYPE_PKCS12, TYPE_JCEKS);

  private final String basedir;

  public P12SignerFactory() {
    this(null);
  }

  /**
   * Constructor.
   * @param basedir the base directory, against which a relative keystore file
   *                ({@code file:<path>}) is resolved. May be {@code null}.
   */
  public P12SignerFactory(String basedir) {
    this.basedir = basedir;
  }

  @Override
  public Set<String> getSupportedSignerTypes() {
    return types;
  }

  @Override
  public boolean canCreateSigner(String type) {
    return types.contains(type.toLowerCase());
  }

  @Override
  public ConcurrentSigner newSigner(
      SecurityFactory securityFactory, String type, SignerConf conf, CertVariant[] certChain)
      throws GenerationException {
    if (securityFactory == null) {
      throw new GenerationException("securityFactory could not be null");
    }

    if (!canCreateSigner(type)) {
      throw new GenerationException("unknown signer type " + type);
    }

    Integer iParallelism;
    try {
      iParallelism = conf.parallelism();
    } catch (InvalidConfException e) {
      throw new GenerationException(e);
    }

    int parallelism = Objects.requireNonNullElseGet(
        iParallelism, securityFactory::dfltSignerParallelism);

    String passwordHint = conf.password();
    char[] password = getPassword(passwordHint);

    String keystore = conf.keystore();
    String keyLabel = conf.keyLabel();

    try (InputStream keystoreStream = getInputStream(keystore)) {
      SignAlgo sigAlgo = conf.algo();
      if (sigAlgo != null && sigAlgo.isMac()) {
        P12MacContentSignerBuilder signerBuilder =
            new P12MacContentSignerBuilder(type, keystoreStream, password, keyLabel, password);
        return signerBuilder.createSigner(sigAlgo, parallelism);
      } else {
        Pkcs12KeyStore ks = KeyUtil.loadPKCS12KeyStore(keystoreStream, password);
        KeypairWithCert keypairWithCert = KeypairWithCert.fromKeystore(
            ks, keyLabel, password, certChain);
        if (sigAlgo == null) {
          KeySpec keySpec = keypairWithCert.certChain()[0].subjectPublicKeyInfo().keySpec();
          sigAlgo = SignAlgo.getDefaultSignAlgo(keySpec, conf.mode());
          conf.setAlgo(sigAlgo);
        }

        // by the algorithm OID: Key.getAlgorithm() is provider-specific (the JDK returns "XDH")
        EcCurveEnum curve = KeyInfoUtil.getCurve(keypairWithCert.getKey());
        if (curve == EcCurveEnum.X25519 || curve == EcCurveEnum.X448) {
          P12XdhMacSignerBuilder signerBuilder =
              getP12XdhMacContentSignerBuilder(conf, keypairWithCert);
          return signerBuilder.createSigner(parallelism);
        }

        if (sigAlgo == null) {
          // ML-KEM, composite ML-KEM: proof of possession with the KEM challenge (kemc)
          throw new XiSecurityException("the key cannot sign");
        }

        P12ContentSignerBuilder signerBuilder = new P12ContentSignerBuilder(keypairWithCert);
        return signerBuilder.createSigner(sigAlgo, parallelism);
      }
    } catch (XiSecurityException | IOException | InvalidConfException ex) {
      throw new GenerationException(String.format(
          "%s: %s", ex.getClass().getName(), ex.getMessage()), ex);
    }
  } // method newSigner

  /**
   * Whether the key entry (the given alias, or the first key entry if alias is null) holds a
   * C509 certificate. Used to pick the certificate format when no certificate chain is given.
   */
  private static boolean hasC509Cert(Pkcs12KeyStore ks, String keyLabel) {
    String alias = keyLabel;
    if (alias == null) {
      for (String a : ks.aliases()) {
        if (ks.isKeyEntry(a)) {
          alias = a;
          break;
        }
      }
    }
    return alias != null && ks.getC509Certificate(alias) != null;
  }

  private static P12XdhMacSignerBuilder getP12XdhMacContentSignerBuilder(
      SignerConf conf, KeypairWithCert keypairWithCert)
      throws GenerationException, XiSecurityException {
    // peer certificate is needed
    List<CertVariant> peerCerts = conf.peerCertificates();
    if (peerCerts == null || peerCerts.isEmpty()) {
      throw new GenerationException("no peer certificate is specified");
    }

    CertVariant myCert = keypairWithCert.certChain()[0];
    CertVariant peerCert = null;

    if (myCert.hasX509()) {
      AlgorithmIdentifier myKeyAlg = myCert.x509().subjectPublicKeyInfo().getAlgorithm();
      for (CertVariant m : peerCerts) {
        if (m.x509().subjectPublicKeyInfo().getAlgorithm().equals(myKeyAlg)) {
          peerCert = m;
          break;
        }
      }
    } else {
      int myKeyAlg = myCert.subjectPublicKeyInfo().c509().algorithm();
      for (CertVariant m : peerCerts) {
        if (m.c509().subjectPublicKeyInfo().algorithm() == myKeyAlg) {
          peerCert = m;
          break;
        }
      }
    }

    if (peerCert == null) {
      throw new GenerationException("could not find peer certificate");
    }

    return new P12XdhMacSignerBuilder(keypairWithCert, peerCert);
  }

  private char[] getPassword(String passwordHint) throws GenerationException {
    char[] password;
    if (passwordHint == null) {
      password = null;
    } else if (!passwordHint.contains(":")) {
      password = passwordHint.toCharArray();
    } else {
      try {
        password = Passwords.resolvePassword(passwordHint);
      } catch (PasswordResolverException ex) {
        throw new GenerationException("could not resolve password: " + ex.getMessage());
      }
    }
    return password;
  }

  private InputStream getInputStream(String str) throws GenerationException {
    if (StringUtil.startsWithIgnoreCase(str, "base64:")) {
      return new ByteArrayInputStream(Base64.decode(str.substring(7))); // "base64:".length() = 7
    } else if (StringUtil.startsWithIgnoreCase(str, "file:")) {
      String fn = str.substring(5); // "file:".length() = 5
      try {
        return Files.newInputStream(Paths.get(IoUtil.resolvePath(basedir, fn)));
      } catch (IOException ex) {
        throw new GenerationException("file not found: " + fn);
      }
    } else {
      throw new GenerationException("unknown content format");
    }
  } // method getInputStream
}
