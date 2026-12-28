// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.api.publisher.CertPublisher;
import org.xipki.ca.api.publisher.CertPublisherException;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataSourceMap;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.util.misc.NameId;

import java.io.Closeable;

/**
 * Identified Cert Publisher.
 *
 * @author Lijun Liao (xipki)
 */
public class IdentifiedCertPublisher implements Closeable {

  private final PublisherEntry entry;

  private final CertPublisher certPublisher;

  public IdentifiedCertPublisher(PublisherEntry entry, CertPublisher certPublisher) {
    this.entry = Args.notNull(entry, "entry");
    this.certPublisher = Args.notNull(certPublisher, "certPublisher");
  }

  public void initialize(CertFormat certFormat, DataSourceMap datasourceConfs)
      throws CertPublisherException {
    certPublisher.initialize(certFormat, entry.conf(), datasourceConfs);
  }

  public boolean caAdded(CertVariant caCert) {
    return certPublisher.caAdded(caCert);
  }

  public boolean certificateAdded(ExtendedCertInfo certInfo) {
    return certPublisher.certificateAdded(certInfo);
  }

  public boolean certificateRevoked(
      CertVariant caCert, CertWithDbId cert, String certprofile, CertRevocationInfo revInfo) {
    return certPublisher.certificateRevoked(caCert, cert, certprofile, revInfo);
  }

  public boolean crlAdded(CertVariant caCert, CrlVariant crl) {
    return certPublisher.crlAdded(caCert, crl);
  }

  public PublisherEntry dbEntry() {
    return entry;
  }

  public NameId ident() {
    return entry.ident();
  }

  public boolean isHealthy() {
    return certPublisher.isHealthy();
  }

  public boolean caRevoked(CertVariant caCert, CertRevocationInfo revocationInfo) {
    return certPublisher.caRevoked(caCert, revocationInfo);
  }

  public boolean caUnrevoked(CertVariant caCert) {
    return certPublisher.caUnrevoked(caCert);
  }

  public boolean certificateUnrevoked(CertVariant caCert, CertWithDbId cert) {
    return certPublisher.certificateUnrevoked(caCert, cert);
  }

  public boolean certificateRemoved(CertVariant caCert, CertWithDbId cert) {
    return certPublisher.certificateRemoved(caCert, cert);
  }

  @Override
  public void close() {
    certPublisher.close();
  }

  public boolean publishesGoodCert() {
    return certPublisher.publishsGoodCert();
  }

}
