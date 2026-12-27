// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.mgmt.entry;

import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.misc.CompareUtil;

import java.security.cert.CertificateEncodingException;

/**
 * Signer Entry.
 *
 * @author Lijun Liao (xipki)
 */
public class SignerEntry extends MgmtEntry {

  private final String name;

  private final String type;

  private String conf;

  private boolean faulty;

  private String base64Cert;

  private CertVariant certificate;

  private ConcurrentSigner signer;

  public ConcurrentSigner signer() {
    return signer;
  }

  public SignerEntry(String name, String type, String conf, String base64Cert) {
    this.name = Args.toNonBlankLower(name, "name");
    this.type = Args.toNonBlankLower(type, "type");
    this.conf = conf;
    this.base64Cert = base64Cert;

    if (base64Cert == null) {
      return;
    }

    try {
      this.certificate = CertUtil.parseCert(StringUtil.toUtf8Bytes(base64Cert));
    } catch (Throwable th) {
      this.faulty = true;
    }
  }

  public void initSigner(SecurityFactory securityFactory) throws GenerationException {
    Args.notNull(securityFactory, "securityFactory");
    if (signer != null) {
      return;
    }

    faulty = true;
    signer = securityFactory.createSigner(type, new SignerConf(conf), certificate);
    if (signer.cert() == null) {
      throw new GenerationException("signer without certificate is not allowed");
    }
    faulty = false;

    if (certificate == null) {
      if (signer.cert() != null) {
        setCertificate(signer.cert());
      }
    }
  } // method initSigner

  public boolean signerIsHealthy() {
    return signer != null && signer.isHealthy();
  }

  public void setCertificate(CertVariant certificate) {
    if (base64Cert != null) {
      throw new IllegalStateException("certificate is already specified by base64Cert");
    }
    this.certificate = certificate;
    this.base64Cert = (certificate == null) ? null
        : Base64.encodeToString(certificate.getEncoded());
  }

  public String name() {
    return name;
  }

  public String type() {
    return type;
  }

  public void setConf(String conf) {
    this.conf = conf;
  }

  public String conf() {
    return conf;
  }

  public boolean isFaulty() {
    return faulty;
  }

  public void setFaulty(boolean faulty) {
    this.faulty = faulty;
  }

  public String base64Cert() {
    return base64Cert;
  }

  public CertVariant certificate() {
    return certificate;
  }

  @Override
  public String toString() {
    return toString(false);
  }

  public String toString(boolean verbose) {
    return toString(verbose, true);
  }

  public String toString(boolean verbose, boolean ignoreSensitiveInfo) {
    StringBuilder sb = new StringBuilder(1000);
    sb.append("name:   ").append(name).append('\n');
    sb.append("faulty: ").append(faulty).append('\n');
    sb.append("type:   ").append(type).append('\n');
    sb.append("conf:   ");
    if (conf == null) {
      sb.append("null");
    } else {
      sb.append(signerConfToString(conf, verbose, ignoreSensitiveInfo));
    }
    sb.append('\n');
    sb.append("cert:   ").append("\n");
    if (certificate != null || base64Cert != null) {
      if (certificate != null) {
        sb.append(CertUtil.formatCert(certificate, verbose));
      } else {
        sb.append("  encoded: ").append(base64Cert);
      }
    } else {
      sb.append("  null");
    }
    return sb.toString();
  } // method toString(boolean, boolean)

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    } else if (!(obj instanceof SignerEntry)) {
      return false;
    }

    SignerEntry objB = (SignerEntry) obj;
    return name.equals(objB.name) && type.equals(objB.type)
        && CompareUtil.equals(conf, objB.conf) && CompareUtil.equals(base64Cert, objB.base64Cert);
  } // method equals

  @Override
  public int hashCode() {
    return name.hashCode();
  }

  static String signerConfToString(
      String signerConf, boolean verbose, boolean ignoreSensitiveInfo) {
    Args.notBlank(signerConf, "signerConf");
    if (ignoreSensitiveInfo) {
      signerConf = SignerConf.eraseSensitiveData(signerConf);
    }

    return (verbose || signerConf.length() < 101) ? signerConf
        : StringUtil.concat(signerConf.substring(0, 97), "...");
  } // method signerConfToString

  @Override
  public JsonMap toCodec() {
    JsonMap ret = new JsonMap().put("name", name).put("type", type).put("conf", conf);

    if (certificate != null) {
      ret.put("certificate", certificate.getEncoded());
    }
    return ret;
  }

  public static SignerEntry parse(JsonMap json) throws CodecException {
    SignerEntry ret = new SignerEntry(json.getNnString("name"),
        json.getNnString("type"), json.getString("conf"), null);

    byte[] bytes = json.getBytes("certificate");
    if (bytes != null) {
      CertVariant cert;
      try {
        cert = CertUtil.parseCert(bytes);
      } catch (CertificateEncodingException e) {
        throw new CodecException(e);
      }
      ret.setCertificate(cert);
    }

    return ret;
  }

}
