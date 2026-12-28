// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.core.EcCurveEnum;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.DHSigStaticKeyCertPair;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.sign.AlgorithmValidator;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.conf.KeystoreConf;
import org.xipki.util.password.PasswordResolverException;
import org.xipki.util.password.Passwords;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Pop Control settings.
 *
 * @author Lijun Liao (xipki)
 */
public class PopControl {

  private final AlgorithmValidator popAlgoValidator;

  /** DH keys and certificates, X.509 and C509. */
  private final List<DHSigStaticKeyCertPair> dhKeyAndCerts = new ArrayList<>(1);

  private final List<X509Cert> dhCerts = new ArrayList<>(1);

  private final List<C509Cert> c509DhCerts = new ArrayList<>(1);

  private final String basedir;

  /**
   * Constructor.
   * @param conf the configuration.
   * @param basedir the base directory, against which relative files are resolved. May be
   *                {@code null}.
   * @throws InvalidConfException if the configuration is invalid.
   */
  public PopControl(GatewayConf.PopControlConf conf, String basedir) throws InvalidConfException {
    this.basedir = basedir;
    // pop signature algorithms
    if (conf.sigAlgos() == null) {
      this.popAlgoValidator = AlgorithmValidator.INSTANCE;
    } else {
      try {
        this.popAlgoValidator =
            AlgorithmValidator.buildAlgorithmValidator(conf.sigAlgos());
      } catch (NoSuchAlgorithmException ex) {
        throw new InvalidConfException("invalid signature algorithm", ex);
      }
    }

    // Diffie-Hellman based POP
    if (conf.dh() != null) {
      try {
        LoadedKeyStore res = loadKeyStore(conf.dh());
        Pkcs12KeyStore ks = res.pkcs12KeyStore;
        if (ks == null) {
          throw new InvalidConfException("invalid dhSig keystore configuration: " +
              "keystore type is not PKCS12: " + conf.dh().type());
        }

        Set<String> aliases = ks.aliases();
        for (String alias : aliases) {
          if (!ks.isKeyEntry(alias)) {
            continue;
          }

          PrivateKeyInfo keyInfo = ks.getKey(alias);
          PrivateKey key = KeyInfoUtil.getPrivateKey(keyInfo);
          // by the algorithm OID: Key.getAlgorithm() is provider-specific (the JDK returns "XDH")
          EcCurveEnum curve = KeyInfoUtil.getCurve(key);
          if (curve != EcCurveEnum.X25519 && curve != EcCurveEnum.X448) {
            // we consider only XDH key
            continue;
          }

          CertVariant cert = ks.getCertificate(alias);
          if (cert != null) {
            dhKeyAndCerts.add(new DHSigStaticKeyCertPair(key, cert));
            if (cert.hasX509()) {
              dhCerts.add(cert.x509());
            } else {
              c509DhCerts.add(cert.c509());
            }
          }
        }
      } catch (GeneralSecurityException ex) {
        throw new InvalidConfException("invalid dhStatic pop configuration", ex);
      }
    }

  } // constructor

  private LoadedKeyStore loadKeyStore(KeystoreConf conf) throws InvalidConfException {
    if (StringUtil.isBlank(conf.type())) {
      throw new InvalidConfException("keystore type is not defined in conf");
    }

    if (conf.keystore() == null) {
      throw new InvalidConfException("keystore is not defined in conf");
    }

    if (StringUtil.isBlank(conf.password())) {
      throw new InvalidConfException("keystore password is not defined in conf");
    }

    char[] password;
    try {
      password = Passwords.resolvePassword(conf.password());
    } catch (PasswordResolverException ex) {
      throw new InvalidConfException("error resolving password");
    }

    try (InputStream is = new ByteArrayInputStream(conf.keystore().readContent(basedir))) {
      String confType = conf.type();
      LoadedKeyStore ret = new LoadedKeyStore();
      ret.password = password;

      if ("PKCS12".equalsIgnoreCase(confType) || "PKCS#12".equalsIgnoreCase(confType)) {
        ret.pkcs12KeyStore = KeyUtil.loadPKCS12KeyStore(is, password);
      } else {
        ret.keyStore = KeyUtil.loadKeyStore(conf.type(), is, password);
      }
      return ret;
    } catch (IOException | XiSecurityException ex) {
      throw new InvalidConfException("error loading keystore", ex);
    }
  }

  public X509Cert[] dhCertificates() {
    return dhCerts.isEmpty() ? null : dhCerts.toArray(new X509Cert[0]);
  }

  public C509Cert[] c509DhCertificates() {
    return c509DhCerts.isEmpty() ? null : c509DhCerts.toArray(new C509Cert[0]);
  }

  /**
   * Returns the DH key and certificate.
   * @param issuer issuer of the certificate. Its format (X.509 or C509) is that of the certificate.
   * @param serial serial number of the certificate.
   * @param keyAlgorithm key algorithm, e.g. X25519.
   * @return the matching DH key and certificate, or {@code null} if none matches.
   */
  public DHSigStaticKeyCertPair getDhKeyCertPair(
      NameVariant issuer, BigInteger serial, String keyAlgorithm) {
    for (DHSigStaticKeyCertPair m : dhKeyAndCerts) {
      if (m.issuer().equals(issuer) && m.serialNumber().equals(serial)
          && KeyInfoUtil.getCurve(m.privateKey()) == EcCurveEnum.ofAlias(keyAlgorithm)) {
        return m;
      }
    }

    return null;
  } // method getDhKeyCertPair

  public AlgorithmValidator popAlgoValidator() {
    return popAlgoValidator;
  }

  private static class LoadedKeyStore {

    private char[] password;

    private KeyStore keyStore;

    private Pkcs12KeyStore pkcs12KeyStore;

  }

}
