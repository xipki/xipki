// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509RdnAttribute;
import org.xipki.c509.name.SpecialText;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.pkix.util.X509Util;

import java.util.List;

/**
 * CA Enroll Bench entry.
 *
 * @author Lijun Liao (xipki)
 */
public class CaEnrollBenchEntry {

  /**
   * Random Dn enumeration.
   */
  public enum RandomDn {

    GIVENNAME,
    SURNAME,
    STREET,
    POSTALCODE,
    O,
    OU,
    CN;

    public static RandomDn getInstance(String text) {
      Args.notNull(text, "text");
      for (RandomDn value : values()) {
        if (value.name().equalsIgnoreCase(text)) {
          return value;
        }
      }
      return null;
    }

  } // class RandomDN

  private static class IncreasableSubject {

    private final NameVariant subjectTemplate;

    private final RDNAttributeType subjectRdnForIncrement;

    private final boolean c509;

    private IncreasableSubject(boolean c509, String subjectTemplate, RandomDn randomDn) {
      Args.notNull(randomDn, "randomDn");
      Args.notBlank(subjectTemplate, "subjectTemplate");
      this.c509 = c509;
      this.subjectTemplate = c509 ? NameVariant.ofC509(new C509Name(subjectTemplate))
          : NameVariant.ofX509(new X500Name(subjectTemplate));

      switch (randomDn) {
        case GIVENNAME:
          this.subjectRdnForIncrement = RDNAttributeType.givenName;
          break;
        case SURNAME:
          this.subjectRdnForIncrement = RDNAttributeType.surname;
          break;
        case STREET:
          this.subjectRdnForIncrement = RDNAttributeType.street;
          break;
        case POSTALCODE:
          this.subjectRdnForIncrement = RDNAttributeType.postalCode;
          break;
        case O:
          this.subjectRdnForIncrement = RDNAttributeType.organization;
          break;
        case OU:
          this.subjectRdnForIncrement = RDNAttributeType.organizationalUnit;
          break;
        case CN:
          this.subjectRdnForIncrement = RDNAttributeType.commonName;
          break;
        default:
          throw new IllegalStateException("should not reach here, unknown randomDn " + randomDn);
      }

      if (!this.subjectTemplate.hasAttribute(this.subjectRdnForIncrement)) {
        throw new IllegalArgumentException("subjectTemplate does not contain DN field " +
            this.subjectRdnForIncrement);
      }
    } // constructor

    private NameVariant getName(long index) {
      if (c509) {
        C509RdnAttribute[] baseRdns = subjectTemplate.c509().getAttributes();

        final int n = baseRdns.length;
        C509RdnAttribute[] newRdns = new C509RdnAttribute[n];

        boolean incremented = false;
        for (int i = 0; i < n; i++) {
          C509RdnAttribute rdn = baseRdns[i];
          if (!incremented) {
            if (rdn.attributeType() == subjectRdnForIncrement.id().nonNullLongId()) {
              String text = rdn.attributeValueAsText();
              rdn = new C509RdnAttribute(subjectRdnForIncrement.id().nonNullLongId(),
                  SpecialText.ofText(text + index));
              incremented = true;
            }
          }

          newRdns[i] = rdn;
        }
        return NameVariant.ofC509(new C509Name(newRdns));
      } else {
        List<RDN> baseRdns = subjectTemplate.x509().getRDNs();

        final int n = baseRdns.size();
        RDN[] newRdns = new RDN[n];

        boolean incremented = false;
        for (int i = 0; i < n; i++) {
          RDN rdn = baseRdns.get(i);
          if (!incremented) {
            if (rdn.getFirst().getType().equals(subjectRdnForIncrement.id().nonNullOid())) {
              String text = X509Util.rdnValueToString(rdn.getFirst().getValue());
              rdn = new RDN(subjectRdnForIncrement.id().nonNullOid(),
                      new Asn1Utf8String(text + index));
              incremented = true;
            }
          }

          newRdns[i] = rdn;
        }
        return NameVariant.ofX509(new X500Name(newRdns));
      }
    } // method getName

  } // class IncreasableSubject

  private final String certprofile;

  private final CaEnrollBenchKeyEntry keyEntry;

  private final IncreasableSubject subject;

  /**
   * @param c509 whether the CA issues C509 certificates.
   * @param keyEntry the source of the public keys, {@code null} if the CA generates the keypairs.
   */
  public CaEnrollBenchEntry(boolean c509, String certprofile, CaEnrollBenchKeyEntry keyEntry,
                            String subjectTemplate, RandomDn randomDn) {
    this.certprofile = Args.notBlank(certprofile, "certprofile");
    this.keyEntry = keyEntry;
    this.subject = new IncreasableSubject(c509, subjectTemplate, randomDn);
  }

  public SubjectPublicKeyInfoVariant getSubjectPublicKeyInfo() throws Exception {
    if (keyEntry == null) {
      return null;
    }

    return keyEntry.getSubjectPublicKeyInfo();
  }

  public NameVariant getName(long index) {
    return subject.getName(index);
  }

  public String getCertprofile() {
    return certprofile;
  }

}
