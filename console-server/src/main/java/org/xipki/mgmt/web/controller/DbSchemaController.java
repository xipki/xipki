// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.mgmt.web.dto.ApiResponse;
import org.xipki.mgmt.web.service.CaManagementService;

import java.util.Map;

/**
 * @author palos.chen@trustasia.com
 */
public class DbSchemaController {

  private final CaManagementService service;

  public DbSchemaController(CaManagementService service) {
    this.service = service;
  }

  public ApiResponse<Map<String, String>> listDbSchemas() throws CaMgmtException {
    return ApiResponse.ok(service.getCaManager().getDbSchemas());
  }

  public ApiResponse<Void> addDbSchema(Map<String, String> request) throws CaMgmtException {
    String name = request.get("name");
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("Schema name required");
    }
    service.getCaManager().addDbSchema(name.strip(), request.get("value"));
    return ApiResponse.ok();
  }

  public ApiResponse<Void> updateDbSchema(String name, Map<String, String> request)
      throws CaMgmtException {
    service.getCaManager().changeDbSchema(name, request.get("value"));
    return ApiResponse.ok();
  }

  public ApiResponse<Void> removeDbSchema(String name) throws CaMgmtException {
    service.getCaManager().removeDbSchema(name);
    return ApiResponse.ok();
  }
}
