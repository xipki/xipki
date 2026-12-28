// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.mgmt.web.service.ProfileCapabilities.CertLevel;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Resolves capabilities from the actual XiPKI profile entry, never from its name.
 *
 * @author palos.chen@trustasia.com
 */
public class ProfileCapabilitiesService {
  private final CaManager manager;

  public ProfileCapabilitiesService(CaManager manager) {
    this.manager = manager;
  }

  public ProfileCapabilities describe(String profileName) {
    if (profileName == null || profileName.isBlank()) {
      return unknown("Profile name is required");
    }
    try {
      CertprofileEntry entry = manager.getCertprofile(profileName);
      if (entry == null || entry.faulty()) {
        return unknown("Unknown or faulty certificate profile");
      }
      if (!"xijson".equalsIgnoreCase(entry.type())) {
        return unknown("Profile type does not expose a supported certificate level");
      }
      JsonMap root = JsonParser.parseMap(entry.conf(), false);
      String rawLevel = root.getString("certLevel");
      if (rawLevel == null) {
        rawLevel = "";
      }
      CertLevel level;
      switch (rawLevel) {
        case "RootCA":
          level = CertLevel.ROOT_CA;
          break;
        case "SubCA":
          level = CertLevel.SUB_CA;
          break;
        case "EndEntity":
          level = CertLevel.END_ENTITY;
          break;
        case "CROSS":
        case "Cross":
          level = CertLevel.CROSS;
          break;
        default:
          level = CertLevel.UNKNOWN;
          break;
      }
      JsonMap basicConstraints = root.getMap("basicConstraints");
      if (basicConstraints == null && root.getList("extensions") != null) {
        for (JsonMap extension : root.getList("extensions").toMapList()) {
          if ("BasicConstraints".equalsIgnoreCase(extension.getString("type"))) {
            basicConstraints = extension.getMap("basicConstraints");
            break;
          }
        }
      }
      Integer pathLen = null;
      if (basicConstraints != null && basicConstraints.getKeys().contains("pathLen")) {
        Object value = basicConstraints.getObject("pathLen");
        if (!(value instanceof Long || value instanceof Integer)
            || ((Number) value).longValue() < 0
            || ((Number) value).longValue() > Integer.MAX_VALUE) {
          return unknown("Invalid profile path length");
        }
        pathLen = ((Number) value).intValue();
      }
      Set<String> algorithms = new LinkedHashSet<>();
      if (root.getList("keyAlgorithms") != null) {
        algorithms.addAll(root.getList("keyAlgorithms").toStringList());
      }
      return new ProfileCapabilities(
          level, pathLen, Set.copyOf(algorithms),
          level == CertLevel.UNKNOWN ? "Unsupported or missing certLevel" : null);
    } catch (Exception ex) {
      return unknown("Certificate profile configuration is invalid");
    }
  }

  private static ProfileCapabilities unknown(String message) {
    return new ProfileCapabilities(CertLevel.UNKNOWN, null, Set.of(), message);
  }
}
