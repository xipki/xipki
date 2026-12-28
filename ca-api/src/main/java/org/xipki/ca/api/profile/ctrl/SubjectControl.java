// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile.ctrl;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.id.RDNAttributeType;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Subject Control settings.
 *
 * @author Lijun Liao (xipki)
 */
public class SubjectControl {

  private final Map<RDNAttributeType, RdnControl> controls;
  private final Map<Asn1Oid, RdnControl> oidControls;
  private final Map<Long, RdnControl> idControls;

  private final List<RDNAttributeType> types;

  public SubjectControl(List<RdnControl> controls, boolean keepRdnOrder) {
    Args.notEmpty(controls, "controls");

    List<RDNAttributeType> sortedOids = new ArrayList<>(controls.size());
    if (keepRdnOrder) {
      for (RdnControl m : controls) {
        sortedOids.add(m.type());
      }
    } else {
      Set<RDNAttributeType> oidSet = new HashSet<>();
      for (RdnControl m : controls) {
        oidSet.add(m.type());
      }

      List<RDNAttributeType> oids = SubjectDnSpec.getForwardDNs();

      for (RDNAttributeType oid : oids) {
        if (oidSet.contains(oid)) {
          sortedOids.add(oid);
        }
      }

      for (RDNAttributeType oid : oidSet) {
        if (!sortedOids.contains(oid)) {
          sortedOids.add(oid);
        }
      }
    }

    this.types = Collections.unmodifiableList(sortedOids);

    this.controls = new HashMap<>();
    this.oidControls = new HashMap<>();
    this.idControls = new HashMap<>();

    for (RdnControl control : controls) {
      RDNAttributeType type = control.type();
      if (this.controls.containsKey(type)) {
        throw new IllegalArgumentException("duplicated subject type " + type);
      }
      this.controls.put(type, control);

      if (type.id().hasOid()) {
        this.oidControls.put(type.id().oid(), control);
      }

      if (type.id().hasLongId()) {
        this.idControls.put(type.id().longId(), control);
      }
    }
  } // constructor

  public RdnControl getControl(RDNAttributeType type) {
    return controls.get(Args.notNull(type, "type"));
  }

  public RdnControl getControl(Asn1Oid type) {
    return oidControls.get(Args.notNull(type, "type"));
  }

  public RdnControl getControl(long type) {
    return idControls.get(type);
  }

  public List<RDNAttributeType> types() {
    return types;
  }

} // class SubjectControl
