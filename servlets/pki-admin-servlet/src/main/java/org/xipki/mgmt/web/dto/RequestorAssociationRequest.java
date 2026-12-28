// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.util.misc.NameId;

import java.util.List;
import java.util.stream.Collectors;

/**
 * @author palos.chen@trustasia.com
 */
public class RequestorAssociationRequest extends StrictRequest {
  private List<String> permissions = List.of("all");
  private List<String> profiles = List.of("all");
  private boolean confirmNonAtomic;

  public List<String> getPermissions() {
    return permissions;
  }

  public void setPermissions(List<String> permissions) {
    this.permissions = permissions;
  }

  public List<String> getProfiles() {
    return profiles;
  }

  public void setProfiles(List<String> profiles) {
    this.profiles = profiles;
  }

  public boolean isConfirmNonAtomic() {
    return confirmNonAtomic;
  }

  public void setConfirmNonAtomic(boolean confirmNonAtomic) {
    this.confirmNonAtomic = confirmNonAtomic;
  }

  public CaHasRequestorEntry entry(String name) {
    if (permissions == null
        || permissions.isEmpty()
        || permissions.stream().anyMatch(p -> p == null || p.isBlank())
        || profiles == null
        || profiles.stream().anyMatch(p -> p == null || p.isBlank())) {
      throw new IllegalArgumentException("Invalid permissions or profile restrictions");
    }
    try {
      Permissions parsed = new Permissions(permissions.stream()
          .map(String::strip).collect(Collectors.toList()));
      int allowed = new Permissions(List.of("all")).value();
      if ((parsed.value() & ~allowed) != 0) {
        throw new IllegalArgumentException("Unsupported permission bits");
      }
      return new CaHasRequestorEntry(new NameId(null, name), parsed,
          profiles.stream().map(String::strip).collect(Collectors.toList()));
    } catch (IllegalArgumentException | InvalidConfException ex) {
      throw new IllegalArgumentException("Invalid permissions", ex);
    }
  }
}
