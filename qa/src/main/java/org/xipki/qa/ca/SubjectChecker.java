// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.xipki.asn1.x500.AttributeTypeAndValue;
import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.registry.ConstRDNAttributeType;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.ctrl.RdnControl;
import org.xipki.ca.api.profile.ctrl.StringType;
import org.xipki.ca.api.profile.ctrl.SubjectControl;
import org.xipki.ca.api.profile.ctrl.TextValidator;
import org.xipki.codec.asn1.Asn1GeneralizedTime;
import org.xipki.codec.asn1.Asn1IA5String;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1PrintableString;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.codec.x509.OIDs;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.pkix.util.X509Util;
import org.xipki.qa.ValidationIssue;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Set;

/**
 * Subject Checker.
 *
 * @author Lijun Liao (xipki)
 */
public class SubjectChecker {

  private final SubjectControl subjectControl;

  public SubjectChecker(SubjectControl subjectControl) {
    this.subjectControl = Args.notNull(subjectControl, "subjectControl");
  }

  public List<ValidationIssue> checkSubject(NameVariant subject, NameVariant requestedSubject) {
    Args.notNull(subject, "subject");
    Args.notNull(requestedSubject, "requestedSubject");

    // collect subject attribute types to check
    Set<RDNAttributeType> types = new HashSet<>(subjectControl.types());
    types.addAll(subject.attributeTypes());

    List<ValidationIssue> result = new LinkedList<>();

    for (RDNAttributeType type : types) {
      ValidationIssue valIssue = createSubjectIssue(type, subject.hasC509());

      try {
        checkSubjectAttribute(valIssue, type, subject, requestedSubject);
      } catch (BadCertTemplateException ex) {
        valIssue.setFailureMessage(ex.getMessage());
      }
      result.add(valIssue);
    }

    return result;
  } // method checkSubject

  private void checkSubjectAttribute(
      ValidationIssue issue, RDNAttributeType type, NameVariant subject,
      NameVariant requestedSubject) throws BadCertTemplateException {
    // control
    RdnControl rdnControl = subjectControl.getControl(type);
    int minOccurs = (rdnControl == null) ? 0 : rdnControl.minOccurs();
    int maxOccurs = (rdnControl == null) ? 0 : rdnControl.maxOccurs();

    int rdnsSize = subject.attributeCount(type);
    if (rdnsSize < minOccurs || rdnsSize > maxOccurs) {
      issue.setFailureMessage("number of RDNs '" + rdnsSize
          + "' is not within [" + minOccurs + ", " + maxOccurs + "]");
      return;
    }

    List<String> requestedCoreAtvTextValues = (rdnControl == null || rdnControl.value() == null)
        ? requestedTexts(type, requestedSubject) : List.of(rdnControl.value());

    if (rdnsSize == 0) {
      // check optional attribute but is present in requestedSubject
      if (maxOccurs > 0 && !requestedCoreAtvTextValues.isEmpty()) {
        issue.setFailureMessage("is absent but expected present");
      }
      return;
    }

    StringBuilder failureMsg = new StringBuilder();

    // check the encoding
    List<String> texts = texts(type, subject, rdnControl.stringType(), failureMsg);
    for (int i = 0; i < texts.size(); i++) {
      String atvTextValue = texts.get(i);
      if (atvTextValue != null) {
        checkAttributeTypeAndValue("RDN[" + i + "]", type, atvTextValue,
            rdnControl, requestedCoreAtvTextValues, i, failureMsg);
      }
    }

    int len = failureMsg.length();
    if (len > 2) {
      failureMsg.delete(len - 2, len);
      issue.setFailureMessage(failureMsg.toString());
    }
  } // method checkSubjectAttribute

  private static List<String> requestedTexts(RDNAttributeType type, NameVariant requestedSubject)
      throws BadCertTemplateException {
    if (requestedSubject.hasC509() || !type.id().hasOid()) {
      return requestedSubject.attributeTexts(type);
    }

    List<String> texts = new ArrayList<>(1);
    for (RDN rdn : requestedSubject.x509().getRDNs(type.id().nonNullOid())) {
      AttributeTypeAndValue firstAtv = rdn.getFirst();
      texts.add(getRdnTextValue(firstAtv.getType(), firstAtv.getValue()));
    }
    return texts;
  }

  /** Returns the text of each RDN, or null for the RDN which is added to the failureMsg. */
  private static List<String> texts(
      RDNAttributeType type, NameVariant subject, StringType stringType, StringBuilder failureMsg)
      throws BadCertTemplateException {
    if (subject.hasC509()) {
      return subject.attributeTexts(type);
    }

    X500Name name = subject.x509();
    List<RDN> rdns = name.getRDNs(type.id().nonNullOid());
    List<String> texts = new ArrayList<>(rdns.size());
    for (int i = 0; i < rdns.size(); i++) {
      RDN rdn = rdns.get(i);
      String text = null;
      if (rdn.size() > 1) {
        failureMsg.append("size of RDN[").append(i).append("] is '")
            .append(rdn.size()).append("' but expected '1'; ");
      } else if (stringType != null && !matchStringType(rdn.get(0).getValue(), stringType)) {
        failureMsg.append("RDN[").append(i).append("] is not of type ")
            .append(stringType.name()).append("; ");
      } else {
        text = getRdnTextValue(rdn.get(0).getType(), rdn.get(0).getValue());
      }
      texts.add(text);
    }
    return texts;
  }

  private static void checkAttributeTypeAndValue(
      String name, RDNAttributeType type, String atvTextValue,
      RdnControl rdnControl, List<String> requestedCoreAtvTextValues,
      int index, StringBuilder failureMsg) {
    boolean emailAddress = RDNAttributeType.emailAddress.equals(type);
    if (emailAddress) {
      atvTextValue = atvTextValue.toLowerCase();
    }

    TextValidator pattern = rdnControl.pattern();
    if (pattern != null && !pattern.isValid(atvTextValue)) {
      failureMsg.append(name).append(" '").append(atvTextValue)
          .append("' is not valid against regex '")
          .append(pattern.pattern()).append("'; ");
      return;
    }

    boolean serialNumber = RDNAttributeType.serialNumber.equals(type);
    if (index >= requestedCoreAtvTextValues.size()) {
      if (!serialNumber) {
        failureMsg.append("is present but not contained in the request; ");
      }
      return;
    }

    String requestedCoreAtvTextValue = requestedCoreAtvTextValues.get(index);
    if (!serialNumber) {
      if (requestedCoreAtvTextValue != null && emailAddress) {
        requestedCoreAtvTextValue = requestedCoreAtvTextValue.toLowerCase();
      }

      if (!atvTextValue.equals(requestedCoreAtvTextValue)) {
        failureMsg.append("content '").append(atvTextValue)
            .append("' but expected '").append(requestedCoreAtvTextValue).append("'; ");
      }
    }
  } // method checkAttributeTypeAndValue

  private static boolean matchStringType(Asn1Primitive atvValue, StringType stringType) {
    boolean correctStringType;
    switch (stringType) {
      case printableString:
        correctStringType = (atvValue instanceof Asn1PrintableString);
        break;
      case utf8String:
        correctStringType = (atvValue instanceof Asn1Utf8String);
        break;
      case ia5String:
        correctStringType = (atvValue instanceof Asn1IA5String);
        break;
      default:
        throw new IllegalStateException("should not reach here, unknown StringType " + stringType);
    } // end switch
    return correctStringType;
  } // method matchStringType

  private static String getRdnTextValue(Asn1Oid rdnType, Asn1Primitive rdnValue)
      throws BadCertTemplateException {
    if (AttributeOIDs.dateOfBirth.equals(rdnType)) {
      if (!(rdnValue instanceof Asn1GeneralizedTime)) {
        throw new BadCertTemplateException("requested RDN is not of GeneralizedTime");
      }
      return ((Asn1GeneralizedTime) rdnValue).getText();
    } else if (AttributeOIDs.postalAddress.equals(rdnType)) {
      if (!(rdnValue instanceof Asn1Sequence)) {
        throw new BadCertTemplateException("requested RDN is not of Sequence");
      }

      Asn1Sequence seq = (Asn1Sequence) rdnValue;
      final int n = seq.size();

      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < n; i++) {
        Asn1Primitive obj = seq.getObjectAt(i);
        sb.append("[").append(i).append("]=").append(X509Util.rdnValueToString(obj)).append(",");
      }

      return sb.toString();
    } else {
      return X509Util.rdnValueToString(rdnValue);
    }
  } // method getRdnTextValue

  private static ValidationIssue createSubjectIssue(RDNAttributeType type, boolean c509) {
    if (c509) {
      String attrName = ConstRDNAttributeType.name(type.id().nonNullLongId());
      return new ValidationIssue("C509.SUBJECT." + attrName,
          "attribute " + attrName + " (" + type + ")");
    }

    Asn1Oid oid = type.id().nonNullOid();
    String attrName = OIDs.getName(oid);
    return new ValidationIssue("X509.SUBJECT." + attrName,
        "attribute " + attrName + " (" + oid.getId() + ")");
  } // method createSubjectIssue

}
