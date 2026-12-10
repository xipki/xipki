// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.mgmt.web.core.Reply;
import org.xipki.mgmt.web.dto.ApiResponse;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.pkix.cert.CrlVariant;

/**
 * CRL management controller.
 *
 * @author palos.chen@trustasia.com
 */
public class CrlController {

  private final CaManagementService service;
  private final AccessControl access;

  public CrlController(CaManagementService service, AccessControl access) {
    this.service = service;
    this.access = access;
  }

  private static CrlVariant requireX509(CrlVariant crl) throws CaMgmtException {
    if (crl != null && !crl.hasX509()) {
      throw new CaMgmtException("Console does not support C509 CRLs");
    }
    return crl;
  }

  public ApiResponse<String> generateCrl(String ca) throws CaMgmtException {
    ca = access.require("CRL_GENERATE", ca, null).name();
    service.requireStarted(ca);
    CrlVariant crl = requireX509(service.getCaManager().generateCrlOnDemand(ca));
    return ApiResponse.ok("CRL generated, number: " + crl.crlNumber());
  }

  public Reply<byte[]> downloadCurrentCrl(String ca) throws Exception {
    ca = access.require("CRL_READ", ca, null).name();
    service.requireStarted(ca);
    CrlVariant crl = requireX509(service.getCaManager().getCurrentCrl(ca));
    if (crl == null) {
      return Reply.status(404).build();
    }

    return Reply.ok()
        .contentType("application/octet-stream")
        .header("Content-Disposition", "attachment; filename=\"" + ca + "-crl.crl\"")
        .body(crl.getEncoded());
  }

  public Reply<byte[]> downloadCrl(String ca, String number) throws Exception {
    ca = access.require("CRL_READ", ca, null).name();
    service.requireStarted(ca);
    if (!number.matches("[0-9]+")) {
      throw new IllegalArgumentException("Invalid CRL number");
    }
    final long crlNumber;
    try {
      crlNumber = Long.parseLong(number);
    } catch (NumberFormatException ex) {
      throw new IllegalArgumentException("Invalid CRL number", ex);
    }
    if (crlNumber <= 0) {
      throw new IllegalArgumentException("Invalid CRL number");
    }
    CrlVariant crl = requireX509(service.getCaManager().getCrl(ca, crlNumber));
    if (crl == null) {
      return Reply.status(404).build();
    }

    return Reply.ok()
        .contentType("application/octet-stream")
        .header("Content-Disposition", "attachment; filename=\"" + ca + "-crl-" + number + ".crl\"")
        .body(crl.getEncoded());
  }
}
