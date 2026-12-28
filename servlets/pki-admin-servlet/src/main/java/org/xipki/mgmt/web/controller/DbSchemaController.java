// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.mgmt.web.dto.ApiResponse;
import org.xipki.mgmt.web.service.CaManagementService;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * @author palos.chen@trustasia.com
 */
public class DbSchemaController {

  private final CaManagementService service;

  public DbSchemaController(CaManagementService service) {
    this.service = service;
  }

  /**
   * Lists all DBSCHEMA entries, the reserved ones (managed by the CA, not editable) first, each
   * group sorted by name. Each entry has the fields name, value and reserved.
   */
  public ApiResponse<List<Map<String, Object>>> listDbSchemas() throws CaMgmtException {
    var manager = service.getCaManager();
    Map<String, String> editable = manager.getDbSchemas(false);
    List<Map<String, Object>> reserved = new ArrayList<>();
    List<Map<String, Object>> others = new ArrayList<>();
    for (var entry : new TreeMap<>(manager.getDbSchemas(true)).entrySet()) {
      boolean isReserved = !editable.containsKey(entry.getKey());
      Map<String, Object> item = new LinkedHashMap<>();
      item.put("name", entry.getKey());
      item.put("value", entry.getValue());
      item.put("reserved", isReserved);
      (isReserved ? reserved : others).add(item);
    }
    reserved.addAll(others);
    return ApiResponse.ok(reserved);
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
