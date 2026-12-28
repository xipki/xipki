// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.mgmt.web.dto.ApiResponse;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.service.CaManagementService;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * @author palos.chen@trustasia.com
 */
public class DashboardController {

  private final CaManagementService service;
  private final AccessControl access;

  public DashboardController(CaManagementService service, AccessControl access) {
    this.service = service;
    this.access = access;
  }

  public ApiResponse<Map<String, Object>> dashboard() throws CaMgmtException {
    CaManager mgr = service.getCaManager();
    Map<String, Object> data = new LinkedHashMap<>();
    var visible = access.visibleCaNames();
    data.put("systemStatus",
        access.has("SYSTEM_READ") ? mgr.getCaSystemStatus().name() : "SCOPED_VIEW");
    data.put("caNames", visible);
    data.put("successfulCaNames",
        mgr.getSuccessfulCaNames().stream().filter(visible::contains).collect(Collectors.toList()));
    data.put("failedCaNames",
        mgr.getFailedCaNames().stream().filter(visible::contains).collect(Collectors.toList()));
    data.put(
        "inactiveCaNames",
        mgr.getInactiveCaNames().stream().filter(visible::contains).collect(Collectors.toList()));
    if (access.has("PROFILE_READ")) {
      data.put("certprofileCount", mgr.getCertprofileNames().size());
    }
    if (access.has("SIGNER_READ")) {
      data.put("signerCount", mgr.getSignerNames().size());
    }
    if (access.has("REQUESTOR_READ")) {
      data.put("requestorCount", mgr.getRequestorNames().size());
    }
    if (access.has("PUBLISHER_READ")) {
      data.put("publisherCount", mgr.getPublisherNames().size());
    }
    return ApiResponse.ok(data);
  }
}
