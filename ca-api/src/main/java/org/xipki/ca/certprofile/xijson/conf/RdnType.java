// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.xijson.conf;

import org.xipki.ca.api.profile.ctrl.RdnControl;
import org.xipki.ca.api.profile.ctrl.StringType;
import org.xipki.ca.api.profile.ctrl.SubjectDnSpec;
import org.xipki.ca.api.profile.ctrl.TextValidator;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.RDNAttributeType;

/**
 * Rdn Type definition.
 *
 * @author Lijun Liao (xipki)
 */
public class RdnType implements JsonEncodable {

  private final RDNAttributeType type;

  private Boolean printableString;

  private String regex;

  private final int minOccurs;

  private final int maxOccurs;

  private final String value;

  private GeneralNameTag toSAN;

  public RdnType(RDNAttributeType type) {
    this(type, null, null, null);
  }

  public RdnType(RDNAttributeType type, String value, Integer minOccurs, Integer maxOccurs) {
    this.type = Args.notNull(type, "type");
    this.value = value;

    this.minOccurs = (minOccurs == null) ? 1 : minOccurs;
    this.maxOccurs = (maxOccurs == null) ? 1 : maxOccurs;

    if (this.minOccurs > this.maxOccurs) {
      throw new IllegalArgumentException("minOccurs (" + this.minOccurs +
          ") may not be greater than maxOccurs (" + this.maxOccurs + ")");
    }

    if (value != null) {
      if (this.minOccurs != 1 || this.maxOccurs != 1) {
        throw new IllegalArgumentException("(minOccurs, maxOccurs) is not (1,1), " +
            "but (" + this.minOccurs + "," + this.maxOccurs + ")");
      }
    }
  }

  public RDNAttributeType type() {
    return type;
  }

  public Boolean printableString() {
    return printableString;
  }

  public void setPrintableString(Boolean printableString) {
    this.printableString = printableString;
  }

  public String regex() {
    return regex;
  }

  public void setRegex(String regex) {
    this.regex = regex;
  }

  public int minOccurs() {
    return minOccurs;
  }

  public int maxOccurs() {
    return maxOccurs;
  }

  public String value() {
    return value;
  }

  public void setToSAN(GeneralNameTag toSAN) {
    if (toSAN == null) {
      return;
    }

    if (this.minOccurs > 1) {
      throw new IllegalArgumentException("minOccurs shall be 1, but is " + this.minOccurs);
    }
    this.toSAN = toSAN;
  }

  public GeneralNameTag toSAN() {
    return toSAN;
  }

  @Override
  public JsonMap toCodec() {
    JsonMap r = new JsonMap().put("type", type.mainAlias())
        .put("minOccurs", (minOccurs == 1 ? null : minOccurs))
        .put("maxOccurs", (maxOccurs == 1 ? null : maxOccurs))
        .put("value", value);
    if (toSAN != null) {
      r.put("toSAN", toSAN.mainAlias());
    }
    r.put("regex", regex).put("printableString", printableString);
    return r;
  }

  public static RdnType parse(JsonMap json) throws CodecException {
    RDNAttributeType type = RDNAttributeType.ofText(json.getNnString("type"));
    RdnType ret = new RdnType(type, json.getString("value"),
        json.getInt("minOccurs"), json.getInt("maxOccurs"));

    String str = json.getString("toSAN");
    if (str != null) {
      ret.setToSAN(GeneralNameTag.ofText(str));
    }
    ret.setRegex(json.getString("regex"));
    ret.setPrintableString(json.getBool("printableString"));
    return ret;
  }

  public RdnControl toRdnControl() {
    RdnControl ret = (value == null)
        ? new RdnControl(type, minOccurs, maxOccurs)
        : new RdnControl(type, value);

    if (regex != null) {
      ret.setPattern(TextValidator.compile(regex));
    }

    ret.setToSAN(toSAN);

    if (printableString != null) {
      ret.setStringType(printableString ? StringType.printableString : StringType.utf8String);
    }

    SubjectDnSpec.fixRdnControl(ret);
    return ret;
  }

} // class RdnType
