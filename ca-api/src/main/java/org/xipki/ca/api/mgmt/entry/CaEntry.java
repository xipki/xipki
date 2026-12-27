// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.mgmt.entry;

import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.CompareUtil;
import org.xipki.util.misc.NameId;

import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;

/**
 * CA Entry.
 *
 * @author Lijun Liao (xipki)
 */
public class CaEntry extends MgmtEntry {

  /**
   * CA Signer configuration.
   */
  public static class CaSignerConf {

    private final SignAlgo algo;

    private final String conf;

    private CaSignerConf(SignAlgo algo, String conf) {
      this.algo = algo;
      this.conf = conf;
    }

    public SignAlgo algo() {
      return algo;
    }

    public String conf() {
      return conf;
    }

  }

  private final NameId ident;

  private final BaseCaInfo base;

  private String signerConf;

  private CertVariant cert;

  private int pathLenConstraint;

  /**
   * certificate chain without the certificate specified in {@code #cert}. The
   * first one issued {@code #cert}, the second one issues the first one, and
   * so on.
   */
  private List<CertVariant> certchain;

  private String subject;

  private String hexSha1OfCert;

  public CaEntry(BaseCaInfo base, NameId ident, String signerConf) {
    this.base = Args.notNull(base, "base");
    this.ident = Args.notNull(ident, "ident");

    if (signerConf != null) {
      Args.notBlank(signerConf, "signerConf");
    }
    this.signerConf = signerConf;
  }

  public BaseCaInfo base() {
    return base;
  }

  public CaEntry copy() {
    CaEntry ret = new CaEntry(base, ident, signerConf);
    ret.pathLenConstraint = pathLenConstraint;
    ret.cert = cert;
    ret.certchain = certchain;
    ret.subject = subject;
    ret.hexSha1OfCert = hexSha1OfCert;
    return ret;
  }

  public static List<CaSignerConf> splitCaSignerConfs(String conf) throws XiSecurityException {
    ConfPairs pairs = new ConfPairs(conf);
    String str = pairs.value("algo");
    if (str == null) {
      throw new XiSecurityException("no algo is defined in CA signerConf");
    }

    List<String> list = StringUtil.split(str, ":");
    if (CollectionUtil.isEmpty(list)) {
      throw new XiSecurityException("empty algo is defined in CA signerConf");
    }

    List<CaSignerConf> signerConfs = new ArrayList<>(list.size());
    for (String n : list) {
      SignAlgo signAlgo;
      try {
        signAlgo = SignAlgo.ofName(n);
      } catch (NoSuchAlgorithmException ex) {
        throw new XiSecurityException(ex.getMessage(), ex);
      }
      pairs.putPair("algo", signAlgo.jceName());
      signerConfs.add(new CaSignerConf(signAlgo, pairs.getEncoded()));
    }

    return signerConfs;
  } // method splitCaSignerConfs

  public NameId ident() {
    return ident;
  }

  public String signerConf() {
    return signerConf;
  }

  public void setSignerConf(String signerConf) {
    this.signerConf = signerConf;
  }

  @Override
  public String toString() {
    return toString(false);
  }

  public String toString(boolean verbose) {
    return toString(verbose, true);
  }

  public String toString(boolean verbose, boolean ignoreSensitiveInfo) {
    int certchainSize = certchain == null ? 0 : certchain.size();
    StringBuilder certchainStr = new StringBuilder(20 + certchainSize * 200);
    if (certchainSize > 0) {
      for (int i = 0; i < certchainSize; i++) {
        certchainStr.append("\ncert[").append(i).append("]:\n");
        certchainStr.append(CertUtil.formatCert(certchain.get(i), verbose));
      }
    } else {
      certchainStr.append("-");
    }

    return StringUtil.concatObjectsCap(1500,
        "id:                   ", ident.id(),
        "\nname:                 ", ident.name(),
        "\nsigner conf:          ", (signerConf == null ? "-"
            : SignerEntry.signerConfToString(signerConf, verbose, ignoreSensitiveInfo)),
        base.toString(verbose),
        "\ncert: \n", CertUtil.formatCert(cert, verbose),
        "\ncertchain: ", certchainStr.toString());
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    } else if (!(obj instanceof CaEntry)) {
      return false;
    }

    return equals((CaEntry) obj, false, false);
  } // method equals(Object)

  public boolean equals(CaEntry obj, boolean ignoreDynamicFields, boolean ignoreId) {
    return base.equals(obj.base, ignoreDynamicFields)
        && CompareUtil.equals(cert, obj.cert)
        && CompareUtil.equals(certchain, obj.certchain)
        && CompareUtil.equals(ident, obj.ident)
        && CompareUtil.equals(signerConf, obj.signerConf);
  }

  @Override
  public int hashCode() {
    return ident.hashCode();
  }

  public void setCert(CertVariant cert) throws CaMgmtException {
    if (cert == null) {
      this.cert = null;
      this.subject = null;
      this.hexSha1OfCert = null;
    } else {
      if (!cert.hasKeyusage(KeyUsage.keyCertSign)) {
        throw new CaMgmtException("CA certificate does not have keyusage keyCertSign");
      }
      this.cert = cert;
      this.pathLenConstraint = cert.basicConstraints();
      if (this.pathLenConstraint < 0) {
        throw new CaMgmtException("given certificate is not a CA certificate");
      }
      this.subject = cert.subjectText();
      byte[] encodedCert = cert.getEncoded();
      this.hexSha1OfCert = HashAlgo.SHA1.hexHash(encodedCert);
    }
  } // method setCert

  public CertVariant cert() {
    return cert;
  }

  public List<CertVariant> certchain() {
    return certchain;
  }

  public void setCertchain(List<CertVariant> certchain) {
    this.certchain = certchain;
  }

  public int pathLenConstraint() {
    return pathLenConstraint;
  }

  public String subject() {
    return subject;
  }

  public String hexSha1OfCert() {
    return hexSha1OfCert;
  }

  @Override
  public JsonMap toCodec() {
    JsonMap ret = new JsonMap();
    ret.put("id", ident.id());
    ret.put("name", ident.name());

    base.toJson(ret);

    if (cert != null) {
      ret.put("cert", cert.getEncoded());
    }

    if (certchain != null) {
      JsonList list = new JsonList();
      for (CertVariant v : certchain) {
        list.add(v.getEncoded());
      }
      ret.put("certchain", list);
    }

    return ret.put("signerConf", signerConf).put("pathLenConstraint", pathLenConstraint);
  }

  public static CaEntry parse(JsonMap json) throws CodecException {
    BaseCaInfo base = BaseCaInfo.parse(json);
    String signerConf = json.getNnString("signerConf");

    CaEntry ret = new CaEntry(base,
        new NameId(json.getInt("id"), json.getNnString("name")), signerConf);

    try {
      byte[] bytes = json.getBytes("cert");
      if (bytes != null) {
        ret.setCert(CertUtil.parseCert(bytes));
      }

      List<byte[]> list = json.getBytesList("certchain");
      if (list != null) {
        List<CertVariant> certchain = new ArrayList<>(list.size());
        ret.setCertchain(certchain);

        for (byte[] v : list) {
          certchain.add(CertUtil.parseCert(v));
        }
      }
    } catch (CaMgmtException | CertificateException e) {
      throw new CodecException("could not decode certificate: " + e.getMessage(), e);
    }

    Integer i = json.getInt("pathLenConstraint");
    if (i != null) {
      ret.pathLenConstraint = i;
    }

    return ret;
  }

}
