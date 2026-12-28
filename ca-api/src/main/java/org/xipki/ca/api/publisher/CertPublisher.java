// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.publisher;

import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataSourceMap;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlVariant;

import java.io.Closeable;

/**
 * Cert Publisher must extend this class.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class CertPublisher implements Closeable {

  protected CertPublisher() {
  }

  /**
   * Initializes me.
   *
   * @param certFormat
   *          Format of the certificates issued by the CA. A publisher must reject a target with
   *          another format. Must not be {@code null}.
   * @param conf
   *          Configuration. Could be {@code null}.
   * @param datasourceConfs
   *          Datasource name to configuration map. Must not be {@code null}.
   * @throws CertPublisherException
   *         If error during the initialization occurs.
   */
  public abstract void initialize(
      CertFormat certFormat, String conf, DataSourceMap datasourceConfs)
      throws CertPublisherException;

  @Override
  public void close() {
  }

  public abstract boolean publishsGoodCert();

  /**
   * Publishes the certificate of the CA.
   * @param caCert
   *          CA certificate to be published. Must not be {@code null}.
   * @return whether the CA is published.
   */
  public abstract boolean caAdded(CertVariant caCert);

  /**
   * Publishes a certificate.
   *
   * @param certInfo
   *          Certificate to be published.
   * @return whether the certificate is published.
   */
  public abstract boolean certificateAdded(ExtendedCertInfo certInfo);

  /**
   * Publishes the revocation of a certificate.
   *
   * @param caCert
   *          CA certificate. Must not be {@code null}.
   * @param cert
   *          Target certificate. Must not be {@code null}.
   * @param certprofile
   *          Certificate profile. Could be {@code null}.
   * @param revInfo
   *          Revocation information. Must not be {@code null}.
   * @return whether the revocation is published.
   */
  public abstract boolean certificateRevoked(
      CertVariant caCert, CertWithDbId cert, String certprofile, CertRevocationInfo revInfo);

  /**
   * Publishes the unrevocation of a certificate.
   *
   * @param caCert
   *          CA certificate. Must not be {@code null}.
   * @param cert
   *          Target certificate. Must not be {@code null}.
   * @return whether the unrevocation is published.
   */
  public abstract boolean certificateUnrevoked(CertVariant caCert, CertWithDbId cert);

  /**
   * Publishes the remove of a certificate.
   *
   * @param caCert
   *          CA certificate. Must not be {@code null}.
   * @param cert
   *          Target certificate. Must not be {@code null}.
   * @return whether the remove is published.
   */
  public abstract boolean certificateRemoved(CertVariant caCert, CertWithDbId cert);

  /**
   * Publishes a CRL.
   *
   * @param caCert
   *          CA certificate. Must not be {@code null}.
   * @param crl
   *          CRL to be published. Must not be {@code null}.
   * @return whether the CRL is published.
   */
  public abstract boolean crlAdded(CertVariant caCert, CrlVariant crl);

  /**
   * Publishes the revocation of a CA.
   *
   * @param caCert
   *          CA certificate. Must not be {@code null}.
   * @param revInfo
   *          Revocation information. Must not be {@code null}.
   * @return whether the CA revocation is published.
   */
  public abstract boolean caRevoked(CertVariant caCert, CertRevocationInfo revInfo);

  /**
   * Publishes the unrevocation of a CA.
   *
   * @param caCert
   *          CA certificate. Must not be {@code null}.
   * @return whether the CA unrevocation is published.
   */
  public abstract boolean caUnrevoked(CertVariant caCert);

  public abstract boolean isHealthy();

}
