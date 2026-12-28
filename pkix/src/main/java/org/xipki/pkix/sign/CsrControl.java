// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.sign;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.StringUtil;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.conf.FileOrValue;

import java.util.List;

/**
 * CSR Control settings.
 *
 * @author Lijun Liao (xipki)
 */
public class CsrControl {

  private final List<CertVariant> peerCerts;

  public CsrControl() {
    this.peerCerts = null;
  }

  public CsrControl(CsrControlConf conf) throws InvalidConfException {
    this(conf, null);
  }

  /**
   * Constructor.
   * @param conf the configuration.
   * @param basedir the base directory, against which relative files are resolved. May be
   *                {@code null}.
   * @throws InvalidConfException if the configuration is invalid.
   */
  public CsrControl(CsrControlConf conf, String basedir) throws InvalidConfException {
    if (conf.peerCerts() == null) {
      this.peerCerts = null;
    } else {
      try {
        String certPem = conf.peerCerts().readContent(basedir);
        this.peerCerts = CertUtil.parseCerts(StringUtil.toUtf8Bytes(certPem));
      } catch (Exception e) {
        throw new InvalidConfException(e);
      }
    }
  }

  public List<CertVariant> peerCerts() {
    return peerCerts;
  }

  /**
   * CSR Control configuration.
   */
  public static class CsrControlConf {

    private FileOrValue peerCerts;

    public FileOrValue peerCerts() {
      return peerCerts;
    }

    public void setPeerCerts(FileOrValue peerCerts) {
      this.peerCerts = peerCerts;
    }

    public static CsrControlConf parse(JsonMap json) throws CodecException {
      CsrControlConf ret = new CsrControlConf();
      ret.setPeerCerts(FileOrValue.parse(json.getMap("peerCerts")));
      return ret;
    }
  }

}
