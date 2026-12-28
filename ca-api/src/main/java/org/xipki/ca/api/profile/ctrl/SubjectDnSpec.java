// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile.ctrl;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.util.conf.Range;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.StringTokenizer;

/**
 * Subject DN Spec.
 *
 * @author Lijun Liao (xipki)
 */
public class SubjectDnSpec {

  private static final Logger LOG = LoggerFactory.getLogger(SubjectDnSpec.class);

  private enum StringControl {
    IA5,
    Printable,
    Utf8,
    PrintableOrUtf8
  }

  /**
   * ranges.
   */
  private static final Range RANGE_1_64 = new Range(1, 64);

  private static final Range RANGE_1_128 = new Range(1, 128);

  private static final Range RANGE_1_255 = new Range(1, 255);

  private static final Range RANGE_POSTAL_CODE = new Range(1, 40);

  private static final Range RANGE_COUNTRY_NAME = new Range(2, 2);

  private static final Range RANGE_POSTAL_ADDRESS = new Range(0, 30);

  private static final Range RANGE_GENDER = new Range(1, 1);

  private static final Range RANGE_DATE_OF_BIRTH = new Range(15, 15);

  // according to specification should be 32768, 256 is specified by
  // Lijun Liao (xipki).
  private static final Range RANGE_NAME = new Range(1, 256);

  private static final Range RANGE_4_4 = new Range(4, 4);

  private static final Range RANGE_8_8 = new Range(8, 8);

  private static final Range RANGE_16_16 = new Range(16, 16);

  private static final Map<RDNAttributeType, Range> RANGES = new HashMap<>();

  private static final Map<RDNAttributeType, TextValidator> PATTERNS = new HashMap<>();

  private static final Map<RDNAttributeType, StringControl> STRING_CONTROLS = new HashMap<>();

  private static final List<RDNAttributeType> FORWARD_DNS;

  private static final Set<String> COUNTRY_AREA_CODES = new HashSet<>();

  static {
    // ----- country/area code -----
    BufferedReader reader = getReader("org.xipki.ca.areacode.cfg", "/conf/areacode.cfg");
    try {
      String line;
      while ((line = reader.readLine()) != null) {
        line = line.trim();
        if (line.isEmpty() || line.startsWith("#")) {
          continue;
        }

        StringTokenizer st = new StringTokenizer(line, ";");
        final int n = st.countTokens();
        // 1. country/area name
        // 2. ISO ALPHA-2 code
        // 3. ISO ALPHA-3 code
        // 4. ISO numeric code
        if (n != 4) {
          LOG.warn("invalid country/area line {}", line);
          continue;
        }

        // skip the name
        st.nextToken();
        String areaCode = st.nextToken().trim();
        COUNTRY_AREA_CODES.add(areaCode.toUpperCase());
      }

      if (LOG.isInfoEnabled()) {
        List<String> list = new ArrayList<>(COUNTRY_AREA_CODES);
        Collections.sort(list);
        LOG.info("area/country codes: {}", list);
      }
    } catch (Exception ex) {
      throw new ExceptionInInitializerError(new Exception(
          "could not load area code: " + ex.getMessage(), ex));
    } finally {
      try {
        reader.close();
      } catch (IOException ex) {
      }
    }

    // ----- RDN order -----
    reader = getReader("org.xipki.ca.rdnorder.cfg", "/conf/rdnorder.cfg");
    List<RDNAttributeType> tmpForwardDNs = new ArrayList<>(25);
    String line;
    try {
      while ((line = reader.readLine()) != null) {
        line = line.trim();
        if (line.isEmpty() || line.startsWith("#")) {
          continue;
        }

        RDNAttributeType type = RDNAttributeType.ofText(line);
        if (type == null) {
          throw new IllegalArgumentException("invalid RDN attribute type " + line);
        }
        tmpForwardDNs.add(type);
      }
    } catch (Exception ex) {
      throw new ExceptionInInitializerError(new Exception(
          "could not load RDN order: " + ex.getMessage(), ex));
    } finally {
      try {
        reader.close();
      } catch (IOException ex) {
      }
    }

    FORWARD_DNS = Collections.unmodifiableList(tmpForwardDNs);
    if (LOG.isInfoEnabled()) {
      StringBuilder sb = new StringBuilder(500);
      sb.append("forward RDNs: ");
      for (RDNAttributeType type : FORWARD_DNS) {
        sb.append(type).append(", ");
      }

      if (!FORWARD_DNS.isEmpty()) {
        sb.delete(sb.length() - 2, sb.length());
      }

      LOG.info(sb.toString());
    }

    // ----- Type, Length -----
    Set<RDNAttributeType> ids = new HashSet<>();

    // businessCategory
    conf(ids, RDNAttributeType.businessCategory, RANGE_1_128, StringControl.PrintableOrUtf8);

    RDNAttributeType[] idList = new RDNAttributeType[] {
        RDNAttributeType.country, RDNAttributeType.jurIncorporationCountry};
    for (RDNAttributeType m : idList) {
      conf(ids, m, RANGE_COUNTRY_NAME, StringControl.Printable);
    }

    // commonName
    conf(ids, RDNAttributeType.commonName, RANGE_1_64, StringControl.PrintableOrUtf8);

    // emailAddress
    conf(ids, RDNAttributeType.emailAddress, RANGE_1_255, StringControl.IA5);

    // domainComponent
    conf(ids, RDNAttributeType.domainComponent, null, StringControl.IA5);

    // RFC 2256 dmdName
    conf(ids, RDNAttributeType.dmdName, null, StringControl.PrintableOrUtf8);

    // generation qualifier
    conf(ids, RDNAttributeType.generationQualifier, RANGE_1_64, StringControl.PrintableOrUtf8);

    // givenName
    conf(ids, RDNAttributeType.givenName, RANGE_1_64, StringControl.PrintableOrUtf8);

    // initials
    conf(ids, RDNAttributeType.initials, RANGE_1_64, StringControl.PrintableOrUtf8);

    // LDAP user ID
    conf(ids, RDNAttributeType.userid, null, StringControl.PrintableOrUtf8);

    // localityName, jurisdictionOfIncorporationLocalityName
    idList = new RDNAttributeType[] {RDNAttributeType.locality,
                RDNAttributeType.jurIncorporationLocality};
    for (RDNAttributeType m : idList) {
      conf(ids, m, RANGE_1_128, StringControl.PrintableOrUtf8);
    }

    // name
    conf(ids, RDNAttributeType.name, RANGE_NAME, StringControl.PrintableOrUtf8);

    // organizationName
    conf(ids, RDNAttributeType.organization, RANGE_1_64, StringControl.PrintableOrUtf8);

    // organizationIdentifier
    conf(ids, RDNAttributeType.organizationIdentifier, RANGE_1_64, StringControl.PrintableOrUtf8);

    // organizationalUnitName
    conf(ids, RDNAttributeType.organizationalUnit, RANGE_1_64, StringControl.PrintableOrUtf8);

    // postalCode
    conf(ids, RDNAttributeType.postalCode, RANGE_POSTAL_CODE, StringControl.PrintableOrUtf8);

    // pseudonym
    conf(ids, RDNAttributeType.pseudonym, RANGE_1_64, StringControl.PrintableOrUtf8);

    // distinguishedNameQualifier
    conf(ids, RDNAttributeType.dnQualifier, RANGE_1_64, StringControl.Printable);

    // serialNumber
    conf(ids, RDNAttributeType.serialNumber, RANGE_1_64, StringControl.Printable);

    // stateOrProvinceName, jurisdictionOfIncorporationStateOrProvinceName
    idList = new RDNAttributeType[] {RDNAttributeType.state,
                RDNAttributeType.jurIncorporationState};
    for (RDNAttributeType m : idList) {
      conf(ids, m, RANGE_1_128, StringControl.PrintableOrUtf8);
    }

    // streetAddress
    conf(ids, RDNAttributeType.street, RANGE_1_128, StringControl.PrintableOrUtf8);

    // surName
    conf(ids, RDNAttributeType.surname, RANGE_1_64, StringControl.PrintableOrUtf8);

    // title
    conf(ids, RDNAttributeType.title, RANGE_1_64, StringControl.PrintableOrUtf8);

    // telefonNumber
    conf(ids, RDNAttributeType.telephone, null, StringControl.PrintableOrUtf8);

    // unstructuredAddress
    conf(ids, RDNAttributeType.unstructuredAddress, null, StringControl.PrintableOrUtf8);

    // trustAnchorID
    conf(ids, RDNAttributeType.trustAnchorID, null, null);

    // unstructuredName
    conf(ids, RDNAttributeType.unstructuredName, null, StringControl.PrintableOrUtf8);

    // CSA Matter specification
    RDNAttributeType[] oids = new RDNAttributeType[] {
        RDNAttributeType.matter_node_id,
        RDNAttributeType.matter_firmware_signing_id,
        RDNAttributeType.matter_icac_id,
        RDNAttributeType.matter_rcac_id,
        RDNAttributeType.matter_fabric_id,
        RDNAttributeType.matter_vvs_id };
    for (RDNAttributeType oid : oids) {
      conf(ids, oid, RANGE_16_16, StringControl.Utf8);
      PATTERNS.put(oid, TextValidator.UPPER_HEX);
    }

    conf(ids, RDNAttributeType.matter_noc_cat, RANGE_8_8, StringControl.Utf8);
    PATTERNS.put(RDNAttributeType.matter_noc_cat, TextValidator.UPPER_HEX);

    conf(ids, RDNAttributeType.matter_oid_vid, RANGE_4_4, StringControl.PrintableOrUtf8);
    PATTERNS.put(RDNAttributeType.matter_oid_vid, TextValidator.UPPER_HEX);

    conf(ids, RDNAttributeType.matter_oid_pid, RANGE_4_4, StringControl.PrintableOrUtf8);
    PATTERNS.put(RDNAttributeType.matter_oid_pid, TextValidator.UPPER_HEX);
  }

  private SubjectDnSpec() {
  }

  private static void conf(
      Set<RDNAttributeType> types, RDNAttributeType type,
      Range range, StringControl stringControl) {
    types.add(type);
    if (range != null) {
      RANGES.put(type, range);
    }

    if (stringControl != null) {
      STRING_CONTROLS.put(type, stringControl);
    }
  }

  public static void fixRdnControl(RdnControl control) {
    RDNAttributeType type = Args.notNull(control, "control").type();

    // pattern
    if (control.pattern() == null && PATTERNS.containsKey(type)) {
      control.setPattern(PATTERNS.get(type));
    }

    // length ranges
    Range specRange = RANGES.get(type);
    if (specRange != null) {
      Range range = control.stringLengthRange();
      if (range == null) {
        control.setStringLengthRange(specRange);
      } else {
        range.setRange(Math.max(specRange.min(), range.min()),
            Math.min(specRange.max(), range.max()));
      }
    }

    StringControl strCtrl = STRING_CONTROLS.get(type);
    if (strCtrl != null) {
      StringType stringType = control.stringType();
      switch (strCtrl) {
        case IA5:
          control.setStringType(StringType.ia5String);
          break;
        case Printable:
          control.setStringType(StringType.printableString);
          break;
        case Utf8:
          control.setStringType(StringType.utf8String);
          break;
        default: // PrintableOrUtf8:
          if (stringType == null) {
            control.setStringType(StringType.utf8String);
          } else if (stringType != StringType.printableString
              && stringType != StringType.utf8String) {
            control.setStringType(StringType.utf8String);
          }
      }
    }
  } // method fixRdnControl

  public static List<RDNAttributeType> getForwardDNs() {
    return FORWARD_DNS;
  }

  public static boolean isValidCountryAreaCode(String code) {
    Args.notBlank(code, "code");
    return COUNTRY_AREA_CODES.isEmpty() || COUNTRY_AREA_CODES.contains(code.toUpperCase());
  }

  static BufferedReader getReader(
      String propKey, String fallbackResourcePath) {
    String confFile = System.getProperty(propKey);
    if (StringUtil.isNotBlank(confFile)) {
      LOG.info("read from file {}", confFile);
      try {
        return Files.newBufferedReader(Paths.get(confFile));
      } catch (IOException ex) {
        throw new IllegalStateException("could not access non-existing file " + confFile);
      }
    } else {
      InputStream confStream = Optional.ofNullable(
          SubjectDnSpec.class.getResourceAsStream(fallbackResourcePath))
          .orElseThrow(() -> new IllegalStateException(
              "could not access non-existing resource " + fallbackResourcePath));
      LOG.info("read from resource {}", fallbackResourcePath);
      return new BufferedReader(new InputStreamReader(confStream, StandardCharsets.UTF_8));
    }
  } // method getReader

}
