// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.codec.crypto.ContentVerifierFactory;
import org.xipki.codec.c509.C509SubjectPublicKey;
import org.xipki.codec.c509.id.ConstSignatureAlgorithm;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.codec.util.Args;
import org.xipki.crypto.api.CryptoApi;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.crypto.core.composite.CompositeMLDSAPublicKey;
import org.xipki.crypto.core.composite.CompositeSigUtil;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.DHSigStaticKeyCertPair;
import org.xipki.pkix.cert.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.CsrControl;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.sign.SignerFactoryRegister;
import org.xipki.pkix.sign.XDHContentVerifierFactory;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.sign.AlgorithmValidator;
import org.xipki.util.misc.LogUtil;
import org.xipki.codec.util.IoUtil;

import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.util.Set;

/**
 * Security Factory Impl.
 *
 * @author Lijun Liao (xipki)
 */
public class SecurityFactoryImpl implements SecurityFactory {

  private static final Logger LOG = LoggerFactory.getLogger(SecurityFactoryImpl.class);

  private static final CryptoApi cryptoApi = CryptoApiFactory.get();

  private int defaultSignerParallelism = 32;

  private SignerFactoryRegister signerFactoryRegister;

  private String basedir;

  private CsrControl csrControl;

  static {
    // Log the System Information
    LogUtil.logSystemInfo(LOG);
  }

  public SecurityFactoryImpl() {
  }

  /**
   * Sets the base directory, against which relative files are resolved.
   * @param basedir the base directory, may be {@code null}.
   */
  public void setBasedir(String basedir) {
    this.basedir = basedir;
  }

  @Override
  public Set<String> supportedSignerTypes() {
    return signerFactoryRegister.supportedSignerTypes();
  }

  @Override
  public CsrControl csrControl() {
    if (csrControl == null) {
      // ignore if file does not exist.
      String csrConfFile = basedir == null ? "xipki/etc/csr.json"
          : IoUtil.resolvePath(basedir, "etc/csr.json");
      Path confFilePath = Path.of(csrConfFile);
      if (!Files.exists(confFilePath)) {
        confFilePath = null;
      }

      if (confFilePath != null) {
        try {
          JsonMap root = JsonParser.parseMap(confFilePath, true);
          CsrControl.CsrControlConf conf = CsrControl.CsrControlConf.parse(root);
          this.csrControl = new CsrControl(conf, basedir);
        } catch (Exception e) {
          LogUtil.error(LOG, e, "error initializing CsrControl with conf file " + csrConfFile);
        }
      }

      if (this.csrControl == null) {
        this.csrControl = new CsrControl();
      }
    }

    return csrControl;
  }

  @Override
  public ConcurrentSigner createSigner(String type, SignerConf conf, CertVariant[] certChain)
      throws GenerationException {
    if (csrControl() != null && conf.peerCertificates() == null) {
      conf.setPeerCertificates(csrControl().peerCerts());
    }

    ConcurrentSigner signer;
    if (certChain != null && certChain.length > 0 && certChain[0].hasC509()) {
      signer = signerFactoryRegister.newSigner(this, type, conf, certChain);
    } else {
      signer = signerFactoryRegister.newSigner(this, type, conf, certChain);
    }

    if (signer.isMac()) {
      return signer;
    }

    SignAlgo signAlgo = signer.algorithm();
    if (signAlgo == SignAlgo.KEM_HMAC_SHA256) {
      return signer;
    }

    if (signer.publicKey() == null) {
      return signer;
    }

    validateSigner(signer, type, conf);
    return signer;
  }

  @Override
  public ContentVerifierFactory getContentVerifierFactory(
      PublicKey publicKey, DHSigStaticKeyCertPair ownerKeyAndCert, SecretKey ownerMasterKey)
      throws InvalidKeyException {
    return KeyUtil.getContentVerifierFactory(publicKey, ownerKeyAndCert, ownerMasterKey);
  }

  @Override
  public PublicKey generatePublicKey(SubjectPublicKeyInfoVariant subjectPublicKeyInfo)
      throws InvalidKeyException {
    try {
      if (subjectPublicKeyInfo.hasX509()) {
        return KeyInfoUtil.getPublicKey(subjectPublicKeyInfo.x509());
      } else {
        return KeyInfoUtil.getPublicKey(subjectPublicKeyInfo.c509().publicKeyInfo());
      }
    } catch (InvalidKeySpecException ex) {
      throw new InvalidKeyException(ex.getMessage(), ex);
    }
  }

  @Override
  public boolean verifyPop(
      CsrVariant csr, AlgorithmValidator algoValidator,
      DHSigStaticKeyCertPair ownerKeyAndCert, SecretKey ownerMasterKey) {
    if (algoValidator == null) {
      algoValidator = AlgorithmValidator.INSTANCE;
    }

    if (csr.hasX509()) {
      CertificationRequest x509Csr = csr.x509Csr();
      AlgorithmIdentifier algId = x509Csr.getSignatureAlgorithm();

      if (!algoValidator.isAlgorithmPermitted(algId)) {
        String algoName;
        try {
          algoName = SignAlgo.ofAlgorithmIdentifier(algId).jceName();
        } catch (Exception ex) {
          algoName = algId.getAlgorithm().getId();
        }

        LOG.error("POP signature algorithm {} not permitted", algoName);
        return false;
      }

      SubjectPublicKeyInfo pkInfo = x509Csr.getSubjectPKInfo();

      try {
        PublicKey pk = KeyInfoUtil.getPublicKey(pkInfo);
        ContentVerifierFactory cvp = getContentVerifierFactory(pk, ownerKeyAndCert, ownerMasterKey);
        return x509Csr.isSignatureValid(cvp);
      } catch (InvalidKeyException | InvalidKeySpecException | SignatureException ex) {
        LogUtil.error(LOG, ex, "could not validate POP of CSR");
        return false;
      }
    } else {
      C509CertificationRequest c509Csr = csr.c509Csr();
      int algId = c509Csr.body().signatureAlgorithm();
      if (!algoValidator.isC509AlgorithmPermitted(algId)) {
        String algoName;
        try {
          algoName = SignAlgo.ofC509AlgorithmIdentifier(algId).jceName();
        } catch (Exception ex) {
          algoName = ConstSignatureAlgorithm.describe(algId);
        }

        LOG.error("POP signature algorithm {} not permitted", algoName);
        return false;
      }

      C509SubjectPublicKey pkInfo = c509Csr.body().subjectPublicKey();

      try {
        PublicKey pk = KeyInfoUtil.getPublicKey(pkInfo);
        ContentVerifierFactory cvp;
        if (ConstSignatureAlgorithm.isEcdhPopSignature(algId)) {
          // sa-ecdhPop-*: the key is an EC key, which is not specific to DH PoP
          if (ownerKeyAndCert == null) {
            LOG.error("could not validate POP of CSR: ownerKeyAndCert is required but absent");
            return false;
          }
          cvp = new XDHContentVerifierFactory(pk, ownerKeyAndCert);
        } else {
          cvp = getContentVerifierFactory(pk, ownerKeyAndCert, ownerMasterKey);
        }
        return c509Csr.verify(cvp);
      } catch (InvalidKeyException | InvalidKeySpecException | SignatureException ex) {
        LogUtil.error(LOG, ex, "could not validate POP of CSR");
        return false;
      }
    }
  } // method verifyPop

  @Override
  public int dfltSignerParallelism() {
    return defaultSignerParallelism;
  }

  public void setDefaultSignerParallelism(int defaultSignerParallelism) {
    this.defaultSignerParallelism = Args.positive(
        defaultSignerParallelism, "defaultSignerParallelism");
  }

  public void setSignerFactoryRegister(SignerFactoryRegister signerFactoryRegister) {
    this.signerFactoryRegister = signerFactoryRegister;
  }

  private static void validateSigner(
      ConcurrentSigner signer, String signerType, SignerConf signerConf)
      throws GenerationException {
    try {
      PublicKey publicKey = signer.publicKey();
      SignAlgo signatureAlgo = signer.algorithm();
      byte[] dummyContent = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
      byte[] signatureValue = signer.atomicX509Sign(dummyContent);

      boolean valid;
      if (publicKey instanceof CompositeMLDSAPublicKey) {
        CompositeMLDSAPublicKey mKey = (CompositeMLDSAPublicKey) publicKey;
        byte[] digestValue = mKey.suite().ph().hash(dummyContent);
        valid = CompositeSigUtil.verifyHash((CompositeMLDSAPublicKey) publicKey,
                  new byte[0], digestValue, signatureValue);
      } else {
        Signature verifier = cryptoApi.newSignature(signatureAlgo.jceName());
        verifier.initVerify(publicKey);
        verifier.update(dummyContent);
        valid = verifier.verify(signatureValue);
      }

      if (!valid) {
        SignerConf copy = signerConf.copy();
        StringBuilder sb = new StringBuilder()
            .append("private key and public key does not match, key type='")
            .append(signerType).append("'; ");
        String pwd = copy.password();
        if (pwd != null) {
          copy.setPassword("****");
        }
        copy.setAlgo(signatureAlgo);
        sb.append("conf='").append(copy.conf());
        CertVariant cert = signer.cert();
        if (cert != null) {
          sb.append("', certificate subject='").append(cert.subjectText()).append("'");
        }

        throw new GenerationException(sb.toString());
      }
    } catch (GeneralSecurityException ex) {
      throw new GenerationException(ex.getMessage(), ex);
    }
  } // method validateSigner

}
