// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.c509;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.gateway.acme.AcmeOrder;
import org.xipki.ca.gateway.acme.AcmeRepo;
import org.xipki.ca.gateway.acme.AcmeSystemException;
import org.xipki.ca.gateway.acme.AcmeUtils;
import org.xipki.ca.gateway.acme.type.CertReqMeta;
import org.xipki.ca.sdk.EnrollCertsRequest;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.NameType;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.util.C509Util;
import org.xipki.util.misc.LogUtil;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * Enrolls the C509 certificates of the finalized CBOR ACME orders.
 *
 * @author Lijun Liao (xipki)
 */
class C509CertEnroller implements Runnable {

  private static final Logger LOG = LoggerFactory.getLogger(C509CertEnroller.class);

  private final AcmeRepo repo;

  private final SdkClient sdk;

  private volatile boolean stopMe;

  public C509CertEnroller(AcmeRepo repo, SdkClient sdk) {
    this.repo = Args.notNull(repo, "repo");
    this.sdk = Args.notNull(sdk, "sdk");
  }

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
      LOG.info("try to enroll C509 certificate for order {}", orderIdStr);

      AcmeOrder order = repo.getOrder(orderId);
      if (order == null) {
        LOG.error("found no order for id {}", orderIdStr);
        continue;
      }

      byte[] csrBytes = order.csr();
      if (csrBytes == null) {
        // if the order is read from database, csr is null in the object,
        // even present in the database
        csrBytes = repo.getCsr(orderId);
      }

      if (csrBytes == null) {
        LOG.error("found no CSR for order {}", orderIdStr);
        continue;
      }

      CertReqMeta certReqMeta = order.certReqMeta();
      EnrollCertsRequest.Entry entry = new EnrollCertsRequest.Entry();
      entry.setNotBefore(certReqMeta.notBefore());
      entry.setNotAfter(certReqMeta.notAfter());
      entry.setCertprofile(certReqMeta.certProfile());

      try {
        C509CertificationRequest csr = C509AcmeCertUtil.parseCsr(csrBytes).csr();
        NameVariant subject = (certReqMeta.subject() == null)
            ? NameVariant.ofC509(csr.subject()) : NameVariant.ofC509(certReqMeta.subject());
        entry.setSubject(new NameType(subject));
        C509Extensions extns = csr.requestedExtensions();
        String cn = C509Util.getCommonName(csr.subject());
        if ((extns == null || !extns.contains(ConstExtensionId.subjectAltName)) && cn != null) {
          // RFC 8555, Section 7.4: the DNS identifier is only in the common name, add the
          // extension subjectAltName with it.
          List<C509Extension> list = new ArrayList<>();
          if (extns != null) {
            list.addAll(extns.asList());
          }
          list.add(C509Extension.nonCritical(ConstExtensionId.subjectAltName,
              C509AltName.of(C509GeneralName.dns(cn))));
          extns = C509Extensions.sorted(list);
        }

        if (extns != null) {
          entry.setExtensions(extns.getEncoded());
        }
        entry.setSubjectPublicKey(csr.subjectPublicKey().getEncoded());
      } catch (CodecException | RuntimeException e) {
        LogUtil.error(LOG, e, "invalid CSR of order " + orderIdStr);
        order.setStatus(OrderStatus.invalid);
        repo.flushOrderIfNotCached(order);
        continue;
      }

      EnrollCertsRequest sdkReq = new EnrollCertsRequest();
      sdkReq.setCaCertMode(EmbedCertsMode.NONE);
      sdkReq.setEntries(new EnrollCertsRequest.Entry[]{entry});

      LOG.info("start enrolling C509 certificate for order {}", orderIdStr);
      try {
        EnrollOrPollCertsResponse sdkResp = sdk.enrollCerts(certReqMeta.ca(), sdkReq);
        EnrollOrPollCertsResponse.Entry sdkRespEntry = sdkResp.entries()[0];
        byte[] certBytes = sdkRespEntry.cert();
        boolean valid = certBytes != null;
        long certNotAfter = 0;
        if (valid) {
          try {
            certNotAfter = C509AcmeCertUtil.parseCert(certBytes).notAfter();
          } catch (Exception ex) {
            LogUtil.error(LOG, ex, "Error parsing enrolled certificate for order " + orderIdStr);
            valid = false;
          }
        } else {
          LOG.error("CA returned error for the order {}: {}", orderIdStr, sdkRespEntry.error());
        }

        if (valid) {
          LOG.info("enrolled C509 certificate for order {}", orderIdStr);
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
