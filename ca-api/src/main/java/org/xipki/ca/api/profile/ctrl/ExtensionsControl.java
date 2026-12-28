// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile.ctrl;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.id.ExtensionID;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Extensions Control settings.
 *
 * @author Lijun Liao (xipki)
 */
public class ExtensionsControl {

  private final Map<ExtensionID, ExtensionControl> controls;
  private final Map<Asn1Oid, ExtensionControl> oidControls;
  private final Map<Long, ExtensionControl> idControls;

  private final List<ExtensionID> types;

  private final boolean keepOrder;

  public ExtensionsControl(List<ExtensionControl> controls, boolean keepOrder) {
    Args.notEmpty(controls, "controls");
    this.keepOrder = keepOrder;

    List<ExtensionID> sortedOids = new ArrayList<>(controls.size());
    if (keepOrder) {
      for (ExtensionControl m : controls) {
        sortedOids.add(m.type());
      }
    } else {
      Set<ExtensionID> oidSet = new HashSet<>();
      for (ExtensionControl m : controls) {
        oidSet.add(m.type());
      }

      List<ExtensionID> oids = List.of(); // TODO: ExtensionSpec.getForwardDNs();

      for (ExtensionID oid : oids) {
        if (oidSet.contains(oid)) {
          sortedOids.add(oid);
        }
      }

      for (ExtensionID oid : oidSet) {
        if (!sortedOids.contains(oid)) {
          sortedOids.add(oid);
        }
      }
    }

    this.types = Collections.unmodifiableList(sortedOids);

    this.controls = new HashMap<>();
    this.idControls = new HashMap<>();
    this.oidControls = new HashMap<>();

    for (ExtensionControl control : controls) {
      ExtensionID id = control.type();
      if (this.controls.containsKey(id)) {
        throw new IllegalArgumentException("duplicated extension ID " + id);
      }
      this.controls.put(id, control);

      if (id.id().hasOid()) {
        this.oidControls.put(id.id().oid(), control);
      }

      if (id.id().hasLongId()) {
        this.idControls.put(id.id().longId(), control);
      }
    }

  } // constructor

  public ExtensionControl getControl(ExtensionID type) {
    return controls.get(Args.notNull(type, "type"));
  }

  public ExtensionControl getControl(Asn1Oid type) {
    return oidControls.get(Args.notNull(type, "type"));
  }

  public ExtensionControl getControl(long type) {
    return idControls.get(Args.notNull(type, "type"));
  }

  public boolean isKeepOrder() {
    return keepOrder;
  }

  public List<ExtensionID> types() {
    return types;
  }

  public boolean containsID(ExtensionID extensionID) {
    return this.types.contains(extensionID);
  }

  public boolean containsID(Asn1Oid extensionID) {
    return this.oidControls.containsKey(extensionID);
  }

  public boolean containsID(long extensionID) {
    return this.idControls.containsKey(extensionID);
  }
} // class ExtensionControl
