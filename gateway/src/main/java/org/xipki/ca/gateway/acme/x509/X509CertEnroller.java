// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.x509;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.gateway.acme.AcmeOrder;
import org.xipki.ca.gateway.acme.AcmeRepo;
import org.xipki.ca.gateway.acme.AcmeSystemException;
import org.xipki.ca.gateway.acme.AcmeUtils;
import org.xipki.ca.gateway.acme.type.CertReqMeta;
import org.xipki.ca.sdk.EnrollCertsRequest;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.NameType;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.util.misc.LogUtil;

import java.util.Iterator;

/**
 * Cert Enroller.
 *
 * @author Lijun Liao (xipki)
 */
class X509CertEnroller implements Runnable {

  private static final Logger LOG = LoggerFactory.getLogger(X509CertEnroller.class);

  private final AcmeRepo repo;

  private final SdkClient sdk;

  public X509CertEnroller(AcmeRepo repo, SdkClient sdk) {
    this.repo = Args.notNull(repo, "repo");
    this.sdk = Args.notNull(sdk, "sdk");
  }

  private boolean stopMe;

  @Override
  public void run() {
    while (!stopMe) {
      try {
        singleRun();
      } catch (Throwable t) {
        LogUtil.error(LOG, t, "expected error");
      }

      try {
        Thread.sleep(1000); // sleep for 1 second.
      } catch (InterruptedException e) {
      }
    }
  }

  public void singleRun() throws AcmeSystemException {
    Iterator<Long> orderIds = repo.getOrdersToEnroll();

    while (orderIds.hasNext()) {
      Long orderId = orderIds.next();
      if (orderId == null) {
        continue;
      }

      String orderIdStr = AcmeUtils.toBase64(orderId) + " (" + orderId + ")";
      LOG.info("try to enroll certificate for order {}", orderIdStr);

      AcmeOrder order = repo.getOrder(orderId);
      if (order == null) {
        LOG.error("found no order for id {}", orderIdStr);
        continue;
      }

      byte[] csr = order.csr();
      if (csr == null) {
        // if the order is read from database, csr is null in the object,
        // even present in the database
        csr = repo.getCsr(orderId);
      }

      if (csr == null) {
        LOG.error("found not CSR for order {}", orderIdStr);
        continue;
      }

      EnrollCertsRequest.Entry entry = new EnrollCertsRequest.Entry();
      CertReqMeta certReqMeta = order.certReqMeta();
      entry.setNotBefore(certReqMeta.notBefore());
      entry.setNotAfter(certReqMeta.notAfter());
      entry.setCertprofile(certReqMeta.certProfile());

      X509AcmeCsr csrInfo;
      try {
        csrInfo = X509AcmeCertUtil.parseCsr(csr);
      } catch (OperationException e) {
        throw new AcmeSystemException(e);
      }

      if (certReqMeta.subject() == null && csrInfo.subjectAltNames() == null
          && csrInfo.commonName() != null) {
        // RFC 8555, Section 7.4: the DNS identifier is only in the commonName, add the
        // extension subjectAlternativeName with it.
        try {
          entry.setSubject(new NameType(csrInfo.encodedSubject()));
          entry.setExtensions(X509AcmeCertUtil.withSubjectAltName(
              csrInfo.encodedExtensions(), csrInfo.commonName()));
          entry.setSubjectPublicKey(csrInfo.encodedSubjectPublicKey());
        } catch (CodecException e) {
          throw new AcmeSystemException(e);
        }
      } else if (certReqMeta.subject() == null) {
        entry.setP10req(csr);
      } else {
        try {
          entry.setSubject(new NameType(
              X509AcmeCertUtil.buildName(certReqMeta.subject()).getEncoded()));

          if (csrInfo.encodedExtensions() != null) {
            entry.setExtensions(csrInfo.encodedExtensions());
          }
          entry.setSubjectPublicKey(csrInfo.encodedSubjectPublicKey());
        } catch (CodecException e) {
          throw new AcmeSystemException(e);
        }
      }

      EnrollCertsRequest sdkReq = new EnrollCertsRequest();
      sdkReq.setCaCertMode(EmbedCertsMode.NONE);
      sdkReq.setEntries(new EnrollCertsRequest.Entry[]{entry});

      LOG.info("start enrolling certificate for order {}", orderIdStr);
      try {
        EnrollOrPollCertsResponse sdkResp = sdk.enrollCerts(certReqMeta.ca(), sdkReq);
        EnrollOrPollCertsResponse.Entry sdkRespEntry = sdkResp.entries()[0];
        byte[] certBytes = sdkRespEntry.cert();
        boolean valid = certBytes != null;
        long certNotAfter = 0;
        if (valid) {
          // check the certificate
          try {
            certNotAfter = X509AcmeCertUtil.parseCert(certBytes).notAfter();
          } catch (Exception ex) {
            LogUtil.error(LOG, ex, "Error parsing enrolled certificate for order " + orderIdStr);
            valid = false;
          }
        } else {
          LOG.error("CA returned error for the order {}: {}", orderIdStr, sdkRespEntry.error());
        }

        if (valid) {
          LOG.info("enrolled certificate for order {}", orderIdStr);
          order.setCert(certBytes, certNotAfter);
          order.setStatus(OrderStatus.valid);
        } else {
          order.setStatus(OrderStatus.invalid);
        }

        repo.flushOrderIfNotCached(order);
      } catch (Throwable t) {
        LogUtil.error(LOG, t);
        order.setStatus(OrderStatus.invalid);
      }
    }
  }

  public void close() {
    stopMe = true;
  }

}
