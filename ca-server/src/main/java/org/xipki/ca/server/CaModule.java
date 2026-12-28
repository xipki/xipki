// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditService;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.Audits;
import org.xipki.util.misc.NameId;

import java.util.ArrayList;
import java.util.List;

/**
 * X509 CA Module.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class CaModule {

  protected final Logger LOG = LoggerFactory.getLogger(getClass());

  protected final NameId caIdent;

  protected final CaInfo caInfo;

  protected final CertVariant caCert;

  protected final List<byte[]> encodedCaCertChain;

  public CaModule(CaInfo caInfo) {
    this.caInfo = Args.notNull(caInfo, "caInfo");
    this.caIdent = caInfo.ident();
    this.caCert = caInfo.cert();
    this.encodedCaCertChain = new ArrayList<>(2);
    this.encodedCaCertChain.add(caCert.getEncoded());
    if (caInfo.certchain() != null) {
      for (CertVariant c : caInfo.certchain()) {
        this.encodedCaCertChain.add(c.getEncoded());
      }
    }
  } // constructor

  protected static AuditService auditService() {
    return Audits.getAuditService();
  }

  protected AuditEvent newAuditEvent(String eventType, RequestorInfo requestor) {
    Args.notNull(eventType, "eventType");
    AuditEvent event = new AuditEvent(CaAuditConstants.APPNAME);
    event.setEventData(CaAuditConstants.NAME_ca, caIdent.name());
    event.setEventType(eventType);
    if (requestor != null) {
      event.setEventData(CaAuditConstants.NAME_requestor, requestor.ident().name());
    }
    return event;
  }

  protected void setEventStatus(AuditEvent event, boolean successful) {
    event.setLevel(successful ? AuditLevel.INFO : AuditLevel.ERROR);
    event.setStatus(successful ? AuditStatus.SUCCESSFUL : AuditStatus.FAILED);
  }

  protected void finish(AuditEvent event, boolean successful) {
    setEventStatus(event, successful);
    event.finish();
    auditService().logEvent(event);
    event.log(LOG);
  }

  protected boolean verifySignature(CertVariant cert) {
    try {
      Args.notNull(cert, "cert").verify(caCert.publicKey());
      return true;
    } catch (Exception ex) {
      LOG.debug("{} while verifying signature: {}", ex.getClass().getName(), ex.getMessage());
      return false;
    }
  } // method verifySignature

}
