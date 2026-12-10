// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import java.util.List;

/**
 * @author palos.chen@trustasia.com
 */
public final class RoleRequests {
  public record Create(String name, String scope, String displayName, String description,
      List<String> permissions, Boolean confirmed) {}

  public record Update(Long revision, Boolean enabled, String displayName, String description,
      List<String> permissions, Boolean confirmed) {}

  private RoleRequests() {}
}
