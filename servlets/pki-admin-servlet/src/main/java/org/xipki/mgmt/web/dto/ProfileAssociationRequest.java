// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.ca.api.mgmt.CaProfileEntry;

import java.util.List;
import java.util.stream.Collectors;

import static org.xipki.mgmt.web.core.Routes.Request.strip;

/**
 * @author palos.chen@trustasia.com
 */
public class ProfileAssociationRequest extends StrictRequest {
  private List<String> aliases = List.of();

  public List<String> getAliases() {
    return aliases;
  }

  public void setAliases(List<String> aliases) {
    this.aliases = aliases;
  }

  public String encoded(String name) {
    validName(name);
    if (aliases == null) {
      throw new IllegalArgumentException("aliases must be a list");
    }
    var names = aliases.stream().map(alias -> validName(strip(alias))).collect(Collectors.toList());
    return new CaProfileEntry(name, names).getEncoded();
  }

  private static String validName(String value) {
    if (value == null || !value.matches("[A-Za-z0-9_.-]+")) {
      throw new IllegalArgumentException("Invalid profile name or alias");
    }
    return value;
  }
}
