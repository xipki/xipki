// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile;

import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.EDIPartyName;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.OtherName;
import org.xipki.asn1.x509.qualified.QCStatement;
import org.xipki.asn1.x509.qualified.QCStatements;
import org.xipki.c509.attr.C509TextAttrValue;
import org.xipki.c509.base.C509OtherName;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509RdnAttribute;
import org.xipki.c509.name.SpecialText;
import org.xipki.c509.registry.ConstGeneralNameTag;
import org.xipki.c509.registry.ConstRDNAttributeType;
import org.xipki.ca.api.profile.ctrl.RdnControl;
import org.xipki.ca.api.profile.ctrl.StringType;
import org.xipki.ca.api.profile.ctrl.SubjectControl;
import org.xipki.ca.api.profile.ctrl.SubjectDnSpec;
import org.xipki.ca.api.profile.ctrl.TextValidator;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1PrintableString;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.OIDs;
import org.xipki.pkix.cert.AttributeVariant;
import org.xipki.pkix.cert.GeneralNameVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.QCStatementID;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.conf.Range;
import org.xipki.util.misc.CollectionUtil;

import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Set;

/**
 * Profile Util.
 *
 * @author Lijun Liao (xipki)
 */
public class ProfileUtil {

  public static SubjectInfo getSubject(NameVariant requestedSubject, SubjectControl scontrol)
      throws BadCertTemplateException {
    if (requestedSubject.hasX509()) {
      return x509GetSubject(requestedSubject.x509(), scontrol);
    } else {
      return c509GetSubject(requestedSubject.c509(), scontrol);
    }
  }

  private static SubjectInfo x509GetSubject(X500Name requestedSubject, SubjectControl scontrol)
      throws BadCertTemplateException {
    Args.notNull(requestedSubject, "requestedSubject");
    List<RDN> requestedRdns = requestedSubject.getRDNs();
    List<RDN> rdns = new LinkedList<>();

    for (RDNAttributeType type : scontrol.types()) {
      RdnControl control = scontrol.getControl(type);
      if (control == null || control.maxOccurs() < 1) {
        continue;
      }

      Asn1Oid typeOid = type.id().nonNullOid();
      String cvalue = control.value();
      RDN[] thisRdns = x509GetRdns(requestedRdns, typeOid);
      int requestedRdnNum = thisRdns == null ? 0 : thisRdns.length;

      if (cvalue == null) {
        if (requestedRdnNum == 0) {
          // not requested and no set in the control
          continue;
        }
      } else {
        if (requestedRdnNum > 0) {
          throw new BadCertTemplateException(requestedRdnNum + " RDNs of type "
              + type + " are requested, but none is allowed.");
        }
      }

      if (cvalue != null) {
        rdns.add(new RDN(typeOid, x509CreateRdnValue(typeOid, cvalue, control)));
      } else {
        // cvalue must be null here.
        for (int i = 0; i < requestedRdnNum; i++) {
          Asn1Primitive value = thisRdns[i].getFirst().getValue();
          rdns.add(x509CreateSubjectRdn(typeOid, value, control));
        }
      }
    } // for

    X500Name grantedSubject = new X500Name(rdns.toArray(new RDN[0]));
    return new SubjectInfo(NameVariant.ofX509(grantedSubject), null);
  } // method getSubject

  private static RDN x509CreateSubjectRdn(Asn1Oid type, Asn1Primitive value, RdnControl option)
      throws BadCertTemplateException {
    String text = X509Util.rdnValueToString(value);
    return new RDN(type, x509CreateRdnValue(type, text, option));
  } // method createSubjectRdn

  private static SubjectInfo c509GetSubject(C509Name requestedSubject, SubjectControl scontrol)
      throws BadCertTemplateException {
    Args.notNull(requestedSubject, "requestedSubject");
    int size = requestedSubject.size();
    List<C509RdnAttribute> rdns = new ArrayList<>(size);

    for (RDNAttributeType type : scontrol.types()) {
      RdnControl control = scontrol.getControl(type);
      if (control == null || control.maxOccurs() < 1) {
        continue;
      }

      String cvalue = control.value();
      C509RdnAttribute[] thisRdns = requestedSubject.getAttribute(type.id().nonNullLongId());
      int requestedRdnNum = thisRdns == null ? 0 : thisRdns.length;

      if (cvalue == null) {
        if (requestedRdnNum == 0) {
          // not requested and not set in the control
          continue;
        }
      } else {
        if (requestedRdnNum > 0) {
          throw new BadCertTemplateException(requestedRdnNum + " RDNs of type "
              + type + " are requested, but none is allowed.");
        }
      }

      long typeId = type.id().nonNullLongId();

      if (cvalue != null) {
        rdns.add(new C509RdnAttribute(typeId, c509CreateRdnValue(typeId, cvalue, control)));
      } else {
        // cvalue must be null here.
        for (int i = 0; i < requestedRdnNum; i++) {
          SpecialText value = thisRdns[i].attributeValue();
          rdns.add(c509CreateSubjectRdn(typeId, value, control));
        }
      }
    } // for

    C509Name grantedSubject = new C509Name(rdns);
    return new SubjectInfo(NameVariant.ofC509(grantedSubject), null);
  } // method getSubject

  private static C509RdnAttribute c509CreateSubjectRdn(
      long type, SpecialText value, RdnControl option)
      throws BadCertTemplateException {
    String text = value.asText();
    return new C509RdnAttribute(type, c509CreateRdnValue(type, text, option));
  } // method createSubjectRdn

  private static SpecialText c509CreateRdnValue(long type, String text, RdnControl option)
      throws BadCertTemplateException {
    if (ConstRDNAttributeType.emailAddress == type) {
      text = text.toLowerCase();
    }

    String tmpText = checkText(text, ConstRDNAttributeType.describe(type), option);
    // C509 encodes the text without string type, the permitted characters are the same as in X.509
    if (option != null && option.stringType() == StringType.printableString) {
      assertPrintableString(tmpText);
    }
    return SpecialText.ofText(tmpText);
  }

  /**
   * Creates GeneralName.
   *
   * @param requestedName
   *        Requested name. Must not be {@code null}.
   * @param modes
   *        Modes to be considered. {@code null} if all GeneralNames are allowed.
   * @return the created GeneralName
   * @throws BadCertTemplateException
   *         If requestedName is invalid or contains entries which are
   *         not allowed in the modes.
   */
  public static GeneralNameVariant createGeneralName(
      GeneralNameVariant requestedName, Set<GeneralNameTag> modes)
      throws BadCertTemplateException {
    try {
      if (requestedName.hasX509()) {
        return GeneralNameVariant.ofX509(x509CreateGeneralName(requestedName.x509(), modes));
      } else {
        return GeneralNameVariant.ofC509(c509CreateGeneralName(requestedName.c509(), modes));
      }
    } catch (CodecException e) {
      throw new BadCertTemplateException("error creating GeneralName", e);
    }
  }

  private static GeneralName x509CreateGeneralName(
      GeneralName requestedName, Set<GeneralNameTag> modes)
      throws BadCertTemplateException, CodecException {
    Args.notNull(requestedName, "requestedName");

    int tag = requestedName.getTagNo();
    if (tag > 0 && tag <= 8) {
      GeneralNameTag mode = null;

      if (modes != null) {
        for (GeneralNameTag m : modes) {
          if (m.id().hasLongId() && m.id().nonNullLongId() == tag) {
            mode = m;
            break;
          }
        }

        if (mode == null) {
          throw new BadCertTemplateException("generalName tag " + tag + " is not allowed");
        }
      }

      switch (tag) {
        case GeneralName.tag_rfc822Name:
          return GeneralName.ofRfc822Name(requestedName.getRfc822Name());
        case GeneralName.tag_dNSName:
          return GeneralName.ofDnsName(requestedName.getDNSName());
        case GeneralName.tag_uri:
          return GeneralName.ofUri(requestedName.getUri());
        case GeneralName.tag_iPAddress:
          return GeneralName.ofIPAddress(requestedName.getIPAddress());
        case GeneralName.tag_registeredID:
          return GeneralName.ofRegisteredID(requestedName.getRegisteredID());
        case GeneralName.tag_directoryName:
          return GeneralName.ofDirectoryName(requestedName.getDirectoryName());
        case GeneralName.tag_ediPartyName: {
          EDIPartyName reqEdi = requestedName.getEdiPartyName();
          return GeneralName.ofEdiPartyName(
              new EDIPartyName(reqEdi.nameAssigner(), reqEdi.partyName()));
        }
        default:
          throw new IllegalStateException("should not reach here, unknown GeneralName tag " + tag);
      }
    } else {
      // othername
      OtherName reqOtherName = requestedName.getOtherName();
      assertOtherNameTypeSupported(reqOtherName.getTypeID(), modes);
      return GeneralName.ofOtherName(reqOtherName);
    }
  } // method createGeneralName

  /**
   * Checks whether the code is a valid countryOfLegislation of the QCStatement QcPSB:
   * an ISO 3166 alpha-2 country code, or 'EU' in the case of European Union law
   * (ETSI TS 119 412-6 V1.2.1, PSB-8.3-05).
   * @param code the code.
   * @return whether the code is valid.
   */
  public static boolean isValidQcPsbCountryOfLegislation(String code) {
    if (code == null || code.length() != 2) {
      return false;
    }

    // must be in upper case
    for (int i = 0; i < 2; i++) {
      char c = code.charAt(i);
      if (c < 'A' || c > 'Z') {
        return false;
      }
    }

    return "EU".equals(code) || SubjectDnSpec.isValidCountryAreaCode(code);
  } // method isValidQcPsbCountryOfLegislation

  /**
   * Validates the statementInfo of the QCStatement QcPSB (ETSI TS 119 412-6 V1.2.1, Annex A).
   * <pre>
   * QcPSB ::= SEQUENCE {
   *   countryOfLegislation      PrintableString (SIZE (2))
   *     (CONSTRAINED BY { -- ISO 3166 alpha-2 country codes or 'EU' -- }),
   *   authSourceIdentification  UTF8String,
   *   legislationIdentification UTF8String }
   * </pre>
   * @param statementInfo the statementInfo.
   * @return the DER-encoded QcPSB.
   * @throws BadCertTemplateException if the statementInfo is not a valid QcPSB.
   */
  public static Asn1Sequence checkQcPsb(Asn1Encodable statementInfo)
      throws BadCertTemplateException {
    if (statementInfo == null) {
      throw new BadCertTemplateException("QcPSB: statementInfo is absent");
    }

    String country;
    String authSource;
    String legislation;
    try {
      Asn1Sequence seq = statementInfo.toAsn1Primitive().asSequence();
      if (seq.size() != 3) {
        throw new BadCertTemplateException("QcPSB: invalid number of fields " + seq.size());
      }

      country = seq.getObjectAt(0).asPrintableString().getString();
      authSource = seq.getObjectAt(1).asUtf8String().getString();
      legislation = seq.getObjectAt(2).asUtf8String().getString();
    } catch (CodecException | RuntimeException ex) {
      throw new BadCertTemplateException("QcPSB: invalid syntax: " + ex.getMessage(), ex);
    }

    if (!isValidQcPsbCountryOfLegislation(country)) {
      throw new BadCertTemplateException("QcPSB: invalid countryOfLegislation '" + country
          + "', neither ISO 3166 alpha-2 country code nor 'EU'");
    }

    if (authSource.trim().isEmpty()) {
      throw new BadCertTemplateException("QcPSB: authSourceIdentification is empty");
    }

    if (legislation.trim().isEmpty()) {
      throw new BadCertTemplateException("QcPSB: legislationIdentification is empty");
    }

    return new Asn1Sequence(new Asn1PrintableString(country),
        new Asn1Utf8String(authSource), new Asn1Utf8String(legislation));
  } // method checkQcPsb

  /**
   * Validates the QCStatements: the statementInfo of each QcPSB statement must be valid.
   * @param qcStatements the value of the extension QCStatements.
   * @throws BadCertTemplateException if the QCStatements is invalid.
   */
  public static void checkQcStatements(QCStatements qcStatements)
      throws BadCertTemplateException {
    if (qcStatements == null) {
      throw new BadCertTemplateException("invalid QCStatements: absent");
    }

    for (int i = 0; i < qcStatements.size(); i++) {
      QCStatement stmt = qcStatements.get(i);
      if (QCStatementID.etsi_qcs_QcPSB.id().nonNullOid().equals(stmt.getStatementId())) {
        checkQcPsb(stmt.getStatementInfo());
      }
    }
  } // method checkQcStatements

  private static C509GeneralName c509CreateGeneralName(
      C509GeneralName requestedName, Set<GeneralNameTag> modes)
      throws BadCertTemplateException {
    Args.notNull(requestedName, "requestedName");

    int tag = requestedName.tag();
    if (tag != ConstGeneralNameTag.otherName) {
      GeneralNameTag mode = null;

      if (modes != null) {
        for (GeneralNameTag m : modes) {
          if (m.isC509Tag() && m.matchId(tag)) {
            mode = m;
            break;
          }
        }

        if (mode == null) {
          throw new BadCertTemplateException("generalName type " +
              ConstGeneralNameTag.describe(tag) + " is not allowed");
        }
      }

      switch (tag) {
        case ConstGeneralNameTag.rfc822Name:
          return C509GeneralName.rfc822(requestedName.text());
        case ConstGeneralNameTag.dNSName:
          return C509GeneralName.dns(requestedName.text());
        case ConstGeneralNameTag.uniformResourceIdentifier:
          return C509GeneralName.uri(requestedName.text());
        case ConstGeneralNameTag.iPAddress:
          return C509GeneralName.ip(requestedName.octets());
        case ConstGeneralNameTag.registeredID:
          return C509GeneralName.registeredId(requestedName.registeredId());
        case ConstGeneralNameTag.directoryName:
          return C509GeneralName.directory(requestedName.directoryName());
        case ConstGeneralNameTag.hardwareModuleName:
          return C509GeneralName.hardwareModuleName(requestedName.otherName());
        case ConstGeneralNameTag.smtpUTF8Mailbox:
          return C509GeneralName.smtpUtf8Mailbox(requestedName.text());
        case ConstGeneralNameTag.MACAddress:
          return C509GeneralName.macAddress(requestedName.octets());
        default:
          throw new IllegalStateException("should not reach here, unknown GeneralName tag "
              + ConstGeneralNameTag.describe(tag));
      }
    } else {
      C509OtherName reqOtherName = requestedName.otherName();
      assertOtherNameTypeSupported(reqOtherName.typeId().asn1(), modes);
      return C509GeneralName.otherName(reqOtherName);
    }
  } // method c509CreateGeneralName

  private static void assertOtherNameTypeSupported(
      Asn1Oid otherNameType, Set<GeneralNameTag> modes) throws BadCertTemplateException {
    if (modes == null) {
      // not restricted
      return;
    }

    boolean supported = false;
    for (GeneralNameTag mode : modes) {
      if (mode.equals(GeneralNameTag.otherName)) {
        supported = true;
        break;
      }

      if (mode.id().hasOid()) {
        if (mode.id().nonNullOid().equals(otherNameType)) {
          supported = true;
          break;
        }
      }
    }

    if (!supported) {
      throw new BadCertTemplateException(
          "otherName with type " + otherNameType.getId() + " is not allowed");
    }
  }

  public static AttributeVariant canonicalizeSubjectDirectoryAttribute(AttributeVariant reqAttr)
      throws BadCertTemplateException {
    try {
      return doCanonicalizeSubjectDirectoryAttribute(reqAttr);
    } catch (CodecException | IllegalArgumentException e) {
      throw new BadCertTemplateException("error canonicalizing SubjectDirectoryAttribute", e);
    }
  }

  private static AttributeVariant doCanonicalizeSubjectDirectoryAttribute(AttributeVariant reqAttr)
      throws BadCertTemplateException, CodecException {
    AttributeType attrType = reqAttr.type();

    if (!(AttributeType.gender.equals(attrType) ||
        AttributeType.dateOfBirth.equals(attrType) ||
        AttributeType.countryOfCitizenship.equals(attrType) ||
        AttributeType.countryOfResidence.equals(attrType))) {
      return reqAttr;
    }

    boolean hasX509 = reqAttr.hasX509();

    if (AttributeType.countryOfCitizenship.equals(attrType) ||
        AttributeType.countryOfResidence.equals(attrType)) {
      String country;
      if (hasX509) {
        boolean citizenShip = AttributeType.countryOfCitizenship.equals(attrType);
        country = citizenShip ? reqAttr.x509().countryOfCitizenship()
            : reqAttr.x509().countryOfResidence();
      } else {
        country = ((C509TextAttrValue) reqAttr.c509().value()).text();
      }

      if (!SubjectDnSpec.isValidCountryAreaCode(country)) {
        throw new BadCertTemplateException(
            "invalid country (" + attrType + "): " + country);
      }
    } else if (AttributeType.gender.equals(attrType)) {
      String gender = hasX509 ? reqAttr.x509().gender()
          : ((C509TextAttrValue) reqAttr.c509().value()).text();
      if (!("M".equalsIgnoreCase(gender) || "F".equalsIgnoreCase(gender))) {
        throw new BadCertTemplateException("invalid gender: " + gender);
      }
    } else { // if (AttributeOIDs.dateOfBirth.equals(attrType)) {
      if (hasX509) {
        String dateOfBirth = reqAttr.x509().getDateOfBirth().getText();
        for (int i = 8; i < 14; i++) {
          char c = dateOfBirth.charAt(i);
          if (c != '0') {
            throw new BadCertTemplateException("invalid dateOfBirth: " + dateOfBirth);
          }
        }
      } else {
        // do nothing
      }
    }
    return reqAttr;
  }

  private static RDN[] x509GetRdns(List<RDN> rdns, Asn1Oid type) {
    Args.notNull(rdns, "rdns");
    Args.notNull(type, "type");

    List<RDN> ret = new ArrayList<>(1);
    for (RDN rdn : rdns) {
      if (rdn.getFirst().getType().equals(type)) {
        ret.add(rdn);
      }
    }

    return CollectionUtil.isEmpty(ret) ? null : ret.toArray(new RDN[0]);
  } // method getRdns

  private static Asn1Primitive x509CreateRdnValue(
      Asn1Oid type, String text, RdnControl option)
      throws BadCertTemplateException {
    if (RDNAttributeType.emailAddress.id().nonNullOid().equals(type)) {
      text = text.toLowerCase();
    }

    String tmpText = checkText(text, OIDs.oidToDisplayName(type), option);

    StringType stringType = option == null ? null : option.stringType();

    if (stringType == null) {
      stringType = StringType.utf8String; // default to UTF8String
    } else if (stringType == StringType.printableString) {
      assertPrintableString(tmpText);
    }

    return stringType.createString(tmpText);
  }

  private static String checkText(String text, String typeDesc, RdnControl option)
      throws BadCertTemplateException {
    String tmpText = text.trim();

    if (option != null) {
      TextValidator pattern = option.pattern();
      if (pattern != null && !pattern.isValid(tmpText)) {
        throw new BadCertTemplateException(String.format(
            "invalid subject %s '%s' against regex '%s'", typeDesc, tmpText, pattern.pattern()));
      }

      int len = tmpText.length();
      Range range = option.stringLengthRange();
      Integer minLen = (range == null) ? null : range.min();

      if (minLen != null && len < minLen) {
        throw new BadCertTemplateException(String.format(
            "subject %s '%s' is too short (length (%d) < minLen (%d))",
            typeDesc, tmpText, len, minLen));
      }

      Integer maxLen = (range == null) ? null : range.max();

      if (maxLen != null && len > maxLen) {
        throw new BadCertTemplateException(String.format(
            "subject %s '%s' is too long (length (%d) > maxLen (%d))",
            typeDesc, tmpText, len, maxLen));
      }
    }

    return tmpText.trim();
  } // method createRdnValue

  private static void assertPrintableString(String text) throws BadCertTemplateException {
    if (!isPrintableString(text)) {
      throw new BadCertTemplateException("'" + text + "' contains non-printableString chars.");
    }
  }

  private static boolean isPrintableString(String text) {
    // PrintableString does not include the at sign (@), ampersand (&),
    // or asterisk (*).
    for (int i = text.length() - 1; i >= 0; i--) {
      char c = text.charAt(i);
      if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == ' ' || c == '\''
              || c == '(' || c == ')' || c == '+' || c == ','
              || c == '-' || c == '.' || c == '/' || c == ':'
              || c == '=' || c == '?')) {
        return false;
      }
    }
    return true;
  }

}
