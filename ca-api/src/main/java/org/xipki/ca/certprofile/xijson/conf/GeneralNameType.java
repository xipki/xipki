// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.xijson.conf;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.OtherNameID;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * General Name Type definition.
 *
 * @author Lijun Liao (xipki)
 */
public class GeneralNameType implements JsonEncodable {

  private final Set<GeneralNameTag> modes;

  public GeneralNameType(Collection<GeneralNameTag> modes) {
    Args.notEmpty(modes, "modes");
    this.modes = (modes instanceof Set<?>) ? (Set<GeneralNameTag>) modes : new HashSet<>(modes);
  }

  public Set<GeneralNameTag> modes() {
    return modes;
  }

  public void addTags(GeneralNameTag... tags) {
    for (GeneralNameTag tag : tags) {
      modes().add(tag);
    }
  } // method addTags

  @Override
  public JsonMap toCodec() {
    List<String> modeNames = new ArrayList<>(modes.size());
    for (GeneralNameTag mode : modes) {
      modeNames.add(mode.mainAlias());
    }
    return new JsonMap().putStrings("modes", modeNames, true);
  }

  public static GeneralNameType parse(JsonMap json) throws CodecException {
    Set<String> list = json.getStringSet("modes");
    Set<GeneralNameTag> tags = new HashSet<>();
    for (String v : list) {
      tags.add(GeneralNameTag.ofText(v));
    }

    // Profiles created before version 7: otherNameTypes restricts the mode otherName to the
    // listed types. Replace this mode by the types, otherwise any otherName would be allowed.
    Set<String> otherNameTypes = json.getStringSet("otherNameTypes");
    if (otherNameTypes != null && tags.remove(GeneralNameTag.otherName)) {
      for (String v : otherNameTypes) {
        OtherNameID type = OtherNameID.ofText(v);
        if (type == null || !type.id().hasOid()) {
          throw new CodecException("unknown otherNameType " + v);
        }
        tags.add(GeneralNameTag.ofOid(type.id().nonNullOid()));
      }

      if (tags.isEmpty()) {
        throw new CodecException("otherNameTypes must not be empty");
      }
    }
    return new GeneralNameType(tags);
  }

}
