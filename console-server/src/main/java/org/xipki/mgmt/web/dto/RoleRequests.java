// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.mgmt.web.core.Routes.Request;

import java.util.List;

/**
 * @author palos.chen@trustasia.com
 */
public final class RoleRequests {
  public record Create(String name, String scope, String displayName, String description,
      List<String> permissions, Boolean confirmed) {
    public Create {
      name = Request.strip(name);
      scope = Request.strip(scope);
      permissions = stripPermissions(permissions);
    }
  }

  public record Update(Long revision, Boolean enabled, String displayName, String description,
      List<String> permissions, Boolean confirmed) {
    public Update {
      permissions = stripPermissions(permissions);
    }
  }

  private static List<String> stripPermissions(List<String> permissions) {
    return permissions == null ? null : permissions.stream().map(Request::strip).toList();
  }

  private RoleRequests() {}
}
