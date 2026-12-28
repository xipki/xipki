// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.c509;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditService;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.Audits;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;
import org.xipki.util.misc.LogUtil;

import java.io.IOException;

/**
 * CBOR ACME (draft-liao-acme-c509) Http Servlet.
 *
 * @author Lijun Liao (xipki)
 */
public class C509AcmeHttpServlet {

  private static final Logger LOG = LoggerFactory.getLogger(C509AcmeHttpServlet.class);

  private final boolean logReqResp;

  private final C509AcmeResponder responder;

  public C509AcmeHttpServlet(boolean logReqResp, C509AcmeResponder responder) {
    this.logReqResp = logReqResp;
    this.responder = Args.notNull(responder, "responder");
  }

  public void service(XiHttpRequest req, XiHttpResponse resp) throws IOException {
    // the responder checks the method per command: HEAD (newNonce, RFC 8555 7.2), GET, POST
    String method = req.getMethod();
    service0(req, "POST".equalsIgnoreCase(method)).fillResponse(resp);
  }

  private HttpResponse service0(XiHttpRequest req, boolean viaPost) throws IOException {
    AuditService auditService = Audits.getAuditService();
    AuditEvent event = new AuditEvent("cacme-gw");

    byte[] requestBytes = null;
    HttpResponse httpResp = null;
    try {
      requestBytes = viaPost ? IoUtil.readAllBytes(req.getInputStream()) : null;
      httpResp = responder.service(req, requestBytes, event);
      if (event.status() == null) {
        event.setStatus(AuditStatus.SUCCESSFUL);
      }
      return httpResp;
    } catch (RuntimeException ex) {
      event.setStatus(AuditStatus.FAILED);
      event.setLevel(AuditLevel.ERROR);
      LOG.error("RuntimeException thrown, this should not happen!", ex);
      return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
    } finally {
      LogUtil.logReqResp("CBOR ACME Gateway", LOG, logReqResp, viaPost,
          req.getRequestURI(), requestBytes, httpResp == null ? null : httpResp.body());

      event.finish();
      auditService.logEvent(event);
      logAuditEvent(event);
    }
  } // method service0

  /**
   * Logs the audit event: as warning if it failed, otherwise as info.
   */
  private static void logAuditEvent(AuditEvent event) {
    if (event.status() == AuditStatus.FAILED) {
      if (LOG.isWarnEnabled()) {
        LOG.warn(event.toTextMessage());
      }
    } else {
      if (LOG.isInfoEnabled()) {
        LOG.info(event.toTextMessage());
      }
    }
  }

}
