// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.asn1.spdm.DmtfDeviceInfo;
import org.xipki.asn1.x500.AttributeTypeAndValue;
import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.codec.asn1.*;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.codec.x509.id.AttributeOIDs;
import org.xipki.codec.x509.id.ExtensionOIDs;
import org.xipki.codec.x509.id.SpdmOIDs;
import org.xipki.codec.x509.id.TcgOIDs;
import org.xipki.codec.x509.id.X509OIDs;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.util.Args;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.Hex;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.asn1.x509.*;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.util.misc.PemEncoder;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.cert.X509Crl;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.util.exception.PkixException;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.cert.CRLException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedList;
import java.util.List;
import java.util.Set;

import static org.xipki.codec.util.Args.notNull;

/**
 * X509 Util.
 *
 * @author Lijun Liao (xipki)
 */
public class X509Util {

  private static final Logger LOG = LoggerFactory.getLogger(X509Util.class);

  private X509Util() {
  }

  public static X509Cert parseCert(File file) throws IOException, CertificateException {
    CertVariant cert = CertUtil.parseCert(file);
    return extractCert(cert, "file");
  }

  public static List<X509Cert> parseCerts(byte[] certsBytes)
      throws IOException, CertificateException {
    try (InputStream is = new ByteArrayInputStream(certsBytes)) {
      return parseCerts(is);
    }
  }

  public static List<X509Cert> parseCerts(File certsFile) throws IOException, CertificateException {
    try (InputStream is = Files.newInputStream(certsFile.toPath())) {
      return parseCerts(is);
    }
  }

  /**
   * Read a list of X.509 certificates from the input stream consisting of
   * several PEM certificates.
   * The specified stream remains open after this method returns.
   * @param certsStream the input stream of PEM certificates.
   * @return a list of X.509 certificates.
   * @throws IOException if IO error occurs while reading the input stream.
   * @throws CertificateException if error occurs parsing the certificates.
   */
  private static List<X509Cert> parseCerts(InputStream certsStream)
      throws IOException, CertificateException {
    List<CertVariant> certs = CertUtil.parseCerts(certsStream);
    return extractCerts(certs, "certsStream");
  }

  public static X509Cert parseCert(byte[] bytes) throws CertificateEncodingException {
    CertVariant cert = CertUtil.parseCert(bytes);
    return extractCert(cert, "bytes");
  }

  public static CertificationRequest parseCsr(File file) throws IOException {
    CsrVariant csr = CertUtil.parseCsr(file);
    return extractCsr(csr, "file");
  }

  public static CertificationRequest parseCsr(byte[] csrBytes) throws IOException {
    CsrVariant csr = CertUtil.parseCsr(csrBytes);
    return extractCsr(csr, "csrBytes");
  }

  public static String toPemCert(X509Cert cert) {
    return CertUtil.toPemCert(CertVariant.ofX509(cert));
  }

  public static X509Crl parseCrl(File file) throws IOException, CRLException {
    CrlVariant crl = CertUtil.parseCrl(file);
    return extractCrl(crl, "file");
  }

  public static X509Crl parseCrl(byte[] encodedCrl) throws CRLException {
    CrlVariant crl = CertUtil.parseCrl(encodedCrl);
    return extractCrl(crl, "encodedCrl");
  }

  /**
   * Build the certificate path. Cross certificate will not be considered.
   * @param targetCert certificate for which the certificate path will be built
   * @param certs collection of certificates.
   * @return the certificate path
   */
  public static X509Cert[] buildCertPath(X509Cert targetCert, Collection<X509Cert> certs) {
    return buildCertPath(targetCert, certs, true);
  }

  /**
   * Build the certificate path. Cross certificate will not be considered.
   * @param targetCert certificate for which the certificate path will be built
   * @param certs collection of certificates.
   * @param includeTargetCert whether to include {@code targetCert} in the result.
   * @return the certificate path
   */
  public static X509Cert[] buildCertPath(
      X509Cert targetCert, Collection<X509Cert> certs, boolean includeTargetCert) {
    return buildCertPath(targetCert, certs, null, includeTargetCert);
  }

  public static X509Cert[] buildCertPath(
      X509Cert targetCert, Collection<X509Cert> certs,
      Collection<X509Cert> trustanchors, boolean includeTargetCert) {
    CertVariant[] certchain = CertUtil.buildCertPath(CertVariant.ofX509(targetCert),
        toCertVariants(certs), toCertVariants(trustanchors), includeTargetCert);
    if (certchain == null) {
      return null;
    }

    X509Cert[] chain = new X509Cert[certchain.length];
    for (int i = 0; i < certchain.length; i++) {
      chain[i] = certchain[i].x509Cert();
    }
    return chain;
  }

  public static String encodePemCertificates(X509Cert[] certchain) {
    if (CollectionUtil.isEmpty(certchain)) {
      return null;
    }

    CertVariant[] chain = new CertVariant[certchain.length];
    for (int i = 0; i < certchain.length; i++) {
      chain[i] = CertVariant.ofX509(certchain[i]);
    }
    return CertUtil.encodePemCertificates(chain);
  }

  public static String encodePemCertificates(byte[][] certchain) {
    if (CollectionUtil.isEmpty(certchain)) {
      return null;
    }

    StringBuilder sb = new StringBuilder();
    for (byte[] bytes : certchain) {
      sb.append(StringUtil.toUtf8String(PemEncoder.encode(bytes, PemEncoder.PemLabel.CERTIFICATE)));
    }
    return sb.toString();
  }

  public static List<X509Cert> listPemCertificates(String encodedCerts)
      throws CertificateException, IOException {
    return extractCerts(CertUtil.listPemCertificates(encodedCerts), "encodedCerts");
  }

  public static boolean issues(X509Cert issuerCert, X509Cert cert) {
    Args.notNull(cert, "cert");
    if (issuerCert == null) {
      return false;
    }
    return CertUtil.issues(CertVariant.ofX509(issuerCert), CertVariant.ofX509(cert));
  }


  public static List<X509Cert> parseCerts(List<FileOrBinary> certsConf)
      throws InvalidConfException {
    return parseCerts(certsConf, null);
  }

  /**
   * Parses the certificates.
   * @param certsConf the certificates, or the files containing them.
   * @param basedir the base directory, against which relative files are resolved. May be
   *                {@code null}.
   * @return the parsed certificates.
   * @throws InvalidConfException if a certificate could not be parsed.
   */
  public static List<X509Cert> parseCerts(List<FileOrBinary> certsConf, String basedir)
      throws InvalidConfException {
    try {
      return extractCerts(CertUtil.parseCerts(certsConf, basedir), "certsConf");
    } catch (CertificateEncodingException e) {
      throw new InvalidConfException(e);
    }
  }

  public static List<CertVariant> toCertVariants(Collection<X509Cert> certs) {
    if (certs == null) {
      return null;
    }

    List<CertVariant> list = new ArrayList<>(certs.size());
    for (X509Cert c : certs) {
      list.add(CertVariant.ofX509(c));
    }
    return list;
  }

  public static CertVariant[] toCertVariants(X509Cert[] certs) {
    if (certs == null) {
      return null;
    }

    CertVariant[] r = new CertVariant[certs.length];
    int i = 0;
    for (X509Cert c : certs) {
      r[i++] = CertVariant.ofX509(c);
    }
    return r;
  }

  public static X509Cert extractCert(CertVariant cert, String paramName)
      throws CertificateEncodingException {
    if (cert == null) {
      return null;
    }

    if (!cert.hasX509()) {
      throw new CertificateEncodingException(
          "given " + paramName + " does not represent an X.509 certificate");
    }
    return cert.x509Cert();
  }

  public static X509Crl extractCrl(CrlVariant crl, String paramName) throws CRLException {
    if (crl == null) {
      return null;
    }

    if (!crl.hasX509()) {
      throw new CRLException(
          "given " + paramName + " does not represent an X.509 CRL");
    }
    return crl.x509Crl();
  }

  public static CertificationRequest extractCsr(CsrVariant csr, String paramName)
      throws IOException {
    if (csr == null) {
      return null;
    }

    if (!csr.hasX509()) {
      throw new IOException(
          "given " + paramName + " does not represent an X.509 CSR");
    }
    return csr.x509Csr();
  }

  public static List<X509Cert> extractCerts(List<CertVariant> certs, String paramName)
      throws CertificateEncodingException {
    if (certs == null) {
      return null;
    }

    for (CertVariant cert : certs) {
      if (!cert.hasX509()) {
        throw new CertificateEncodingException(
            "given " + paramName + " does not represent X.509 certificates");
      }
    }

    List<X509Cert> r = new LinkedList<>();
    for (CertVariant cert : certs) {
      r.add(cert.x509Cert());
    }
    return r;
  }

  public static X509Cert[] extractCerts(CertVariant[] certs, String paramName)
      throws CertificateEncodingException {
    if (certs == null) {
      return null;
    }

    for (CertVariant cert : certs) {
      if (!cert.hasX509()) {
        throw new CertificateEncodingException(
            "given " + paramName + " does not represent X.509 certificates");
      }
    }

    X509Cert[] r = new X509Cert[certs.length];
    int i = 0;
    for (CertVariant cert : certs) {
      r[i++] = cert.x509Cert();
    }
    return r;
  }

  public static SubjectPublicKeyInfo toRfc3279Style(SubjectPublicKeyInfo publicKeyInfo) {
    try {
      KeySpec keySpec = KeySpec.ofPublicKey(publicKeyInfo);
      if (keySpec == null || publicKeyInfo.getAlgorithm().equals(keySpec.algorithmIdentifier())) {
        return publicKeyInfo;
      }

      return new SubjectPublicKeyInfo(keySpec.algorithmIdentifier(),
                publicKeyInfo.getSubjectPublicKey());
    } catch (RuntimeException e) {
      throw e;
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  } // method toRfc3279Style

  public static String getCommonName(X500Name name) {
    List<RDN> rdns = notNull(name, "name").getRDNs(AttributeOIDs.commonName);
    if (rdns != null && !rdns.isEmpty()) {
      RDN rdn = rdns.get(0);
      AttributeTypeAndValue atv = null;
      if (rdn.isMultiValued()) {
        for (AttributeTypeAndValue m : rdn) {
          if (m.getType().equals(AttributeOIDs.commonName)) {
            atv = m;
            break;
          }
        }
      } else {
        atv = rdn.getFirst();
      }
      return (atv == null) ? null : rdnValueToString(atv.getValue());
    }
    return null;
  } // method getCommonName

  public static X500Name reverse(X500Name name) {
    List<RDN> orig = notNull(name, "name").getRDNs();
    final int n = orig.size();
    RDN[] newRdn = new RDN[n];
    for (int i = 0; i < n; i++) {
      newRdn[i] = orig.get(n - 1 - i);
    }
    return new X500Name(newRdn);
  }

  public static String x500NameText(X500Name name) {
    StringBuilder buf = new StringBuilder(20);
    notNull(name, "name").toString(buf, 0);
    return buf.toString();
  }

  public static long fpCanonicalizedName(X500Name name) {
    return FpIdCalculator.hash(StringUtil.toUtf8Bytes(canonicalizeName(notNull(name, "name"))));
  }

  public static String canonicalizeName(X500Name name) {
    Set<Asn1Oid> tmpTypes = notNull(name, "name").getAttributeTypes();
    int len = tmpTypes.size();
    List<String> types = new ArrayList<>(len);
    for (Asn1Oid type : tmpTypes) {
      types.add(type.getId());
    }

    Collections.sort(types);

    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < len; i++) {
      String type = types.get(i);
      if (i > 0) {
        sb.append(",");
      }
      sb.append(type).append("=");
      List<RDN> rdns = name.getRDNs(new Asn1Oid(type));

      List<String> values = new ArrayList<>(1);
      for (RDN rdn : rdns) {
        if (rdn.isMultiValued()) {
          for (AttributeTypeAndValue atv : rdn) {
            if (type.equals(atv.getType().getId())) {
              values.add(valueToString(atv.getValue()).toLowerCase());
            }
          }
        } else {
          values.add(valueToString(rdn.getFirst().getValue()).toLowerCase());
        }
      } // end for(j)

      sb.append(values.get(0));

      final int n2 = values.size();
      if (n2 > 1) {
        for (int j = 1; j < n2; j++) {
          sb.append(";").append(values.get(j));
        }
      }
    } // end for(i)

    return sb.toString();
  } // method canonicalizeName

  public static String rdnValueToString(Asn1Encodable value) {
    Args.notNull(value, "value");
    if (value instanceof AbstractAsn1String) { // && !(value instanceof DERUniversalString)) {
      return ((AbstractAsn1String) value).getString();
    } else {
      return "#" + Hex.encode(value.getEncoded());
    }
  }

  public static org.xipki.asn1.x509.KeyUsage createKeyUsage(Set<KeyUsage> usages) {
    Args.notEmpty(usages, "usages");

    org.xipki.asn1.x509.KeyUsage[] singleUsages = new org.xipki.asn1.x509.KeyUsage[usages.size()];
    int i = 0;
    for (KeyUsage keyUsage : usages) {
      singleUsages[i++] = keyUsage.asn1();
    }

    return new org.xipki.asn1.x509.KeyUsage(singleUsages);
  }

  public static ExtendedKeyUsage createExtendedUsage(Collection<Asn1Oid> usages) {
    Args.notNull(usages, "usages");

    List<Asn1Oid> list = new ArrayList<>(usages);
    list.sort(Comparator.comparing(Asn1Oid::getId));
    list = removeDuplication(list);

    return new ExtendedKeyUsage(list.toArray(new Asn1Oid[0]));
  }

  // sort the list and remove duplicated OID.
  private static List<Asn1Oid> removeDuplication(List<Asn1Oid> oids) {
    List<Asn1Oid> res = new ArrayList<>(oids.size());
    for (Asn1Oid n : oids) {
      if (!res.contains(n)) {
        res.add(n);
      }
    }
    return res;
  }

  public static String cutText(String text, int maxLen) {
    if (notNull(text, "text").length() <= maxLen) {
      return text;
    }
    return StringUtil.concat(text.substring(0, maxLen - 13), "...skipped...");
  }

  public static String cutX500Name(X500Name name, int maxLen) {
    return cutText(x500NameText(name), maxLen);
  }

  public static Extension createExtnSubjectAltName(List<String> taggedValues, boolean critical)
      throws PkixException {
    GeneralNames names = createGeneralNames(taggedValues);
    if (names == null) {
      return null;
    }

    return Extension.ofSubjectAlternativeName(critical, names);
  } // method createExtnSubjectAltName

  public static Extension createExtnSubjectInfoAccess(
      List<String> accessMethodAndLocations, boolean critical) throws PkixException {
    if (CollectionUtil.isEmpty(accessMethodAndLocations)) {
      return null;
    }

    List<AccessDescription> vector = new ArrayList<>(accessMethodAndLocations.size());
    for (String accessMethodAndLocation : accessMethodAndLocations) {
      vector.add(createAccessDescription(accessMethodAndLocation));
    }

    SubjectInfoAccessSyntax syntax = new SubjectInfoAccessSyntax(vector);
    return Extension.ofSubjectInfoAccess(critical, syntax);
  } // method createExtnSubjectInfoAccess

  private static AccessDescription createAccessDescription(String accessMethodAndLocation)
      throws PkixException {
    ConfPairs pairs;
    try {
      pairs = new ConfPairs(notNull(accessMethodAndLocation, "accessMethodAndLocation"));
    } catch (IllegalArgumentException ex) {
      throw new PkixException("invalid accessMethodAndLocation " + accessMethodAndLocation);
    }

    Set<String> oids = pairs.names();
    if (oids == null || oids.size() != 1) {
      throw new PkixException("invalid accessMethodAndLocation " + accessMethodAndLocation);
    }

    String accessMethodS = oids.iterator().next();
    String taggedValue = pairs.value(accessMethodS);
    Asn1Oid accessMethod = new Asn1Oid(accessMethodS);

    GeneralName location = createGeneralName(taggedValue);
    return new AccessDescription(accessMethod, location);
  } // method createAccessDescription

  private static GeneralNames createGeneralNames(List<String> taggedValues)
      throws PkixException {
    if (CollectionUtil.isEmpty(taggedValues)) {
      return null;
    }

    int len = taggedValues.size();
    GeneralName[] names = new GeneralName[len];
    for (int i = 0; i < len; i++) {
      names[i] = createGeneralName(taggedValues.get(i));
    }
    return new GeneralNames(names);
  } // method createGeneralNames

  /**
  * Creates {@link GeneralName} from the tagged value.
  * @param taggedValue [tag]value, and the value for tags otherName and
   *       ediPartyName is type=value.
  * @return the created {@link GeneralName}
  * @throws PkixException
  *         if the {@code taggedValue} is invalid.
  */
  private static GeneralName createGeneralName(String taggedValue) throws PkixException {
    String tagS = null;
    String value = null;
    if (Args.notBlank(taggedValue, "taggedValue").charAt(0) == '[') {
      int idx = taggedValue.indexOf(']', 1);
      if (idx > 1 && idx < taggedValue.length() - 1) {
        tagS = taggedValue.substring(1, idx).toLowerCase();
        value = taggedValue.substring(idx + 1);
      }
    }

    int tag = getTag(tagS);

    switch (tag) {
      case GeneralName.tag_otherName: {
        if (value == null) {
          throw new PkixException("invalid otherName: null");
        }

        int idxSep = value.indexOf("=");
        if (idxSep == -1 || idxSep == 0 || idxSep == value.length() - 1) {
          throw new PkixException("invalid otherName " + value);
        }

        String otherTypeOid = value.substring(0, idxSep);
        Asn1Oid type = new Asn1Oid(otherTypeOid);
        String otherValue = value.substring(idxSep + 1);

        String prefix = null;
        if (StringUtil.startsWithIgnoreCase(otherValue, "printablestring:")) {
          // "printablestring:".length() = 16
          prefix = "printablestring:";
          otherValue = otherValue.substring(16);
        } else if (StringUtil.startsWithIgnoreCase(otherValue, "utf8string:")) {
          // "utf8string:".length() = 11
          prefix = "utf8string:";
          otherValue = otherValue.substring(11);
        } else if (StringUtil.startsWithIgnoreCase(otherValue, "ia5string:")) {
          // "ia5string:".length() = 11
          prefix = "ia5string:";
          otherValue = otherValue.substring(11);
        } else if (StringUtil.startsWithIgnoreCase(otherValue, "bmpstring:")) {
          // "bmpstring:".length() = 11
          prefix = "bmpstring:";
          otherValue = otherValue.substring(11);
        }

        OtherName on;
        if (type.equals(X509OIDs.id_on_MACAddress)) {
          try {
            on = OtherName.ofMacAddress(Hex.decode(otherValue));
          } catch (CodecException e) {
            throw new PkixException("invalid MACAddress: '" + otherValue + "'", e);
          }
        } else if (type.equals(X509OIDs.id_on_SmtpUTF8Mailbox)) {
          try {
            on = OtherName.ofSmtpUTF8Mailbox(otherValue);
          } catch (CodecException e) {
            throw new PkixException("invalid SmtpUTF8Mailbox: '" + otherValue + "'", e);
          }
        } else if (type.equals(SpdmOIDs.id_DMTF_device_info)) {
          try {
            on = OtherName.ofDmtfDeviceInfo(new DmtfDeviceInfo(otherValue));
          } catch (CodecException e) {
            throw new PkixException("invalid DMTF device info: '" + otherValue + "'", e);
          }
        } else if (type.equals(ExtensionOIDs.id_microsoft_objectSid)) {
          on = OtherName.ofMicrosoftObjectSid(otherValue.getBytes(StandardCharsets.US_ASCII));
        } else if (type.equals(X509OIDs.id_on_hardwareModuleName)) {
          throw new PkixException("Specifying otherName in this way " +
              "is not supported for id_on_hardwareModuleName unsupported");
        } else if (type.equals(TcgOIDs.tcg_at_platformIdentifier)) {
          throw new PkixException("Specifying otherName in this way " +
              "is not supported for tcg_at_platformIdentifier unsupported");
        } else {
          Asn1Primitive asn1Value;
          if (prefix == null) {
            asn1Value = new Asn1Utf8String(otherValue);
          } else if (prefix.equals("printablestring:")) {
            asn1Value = new Asn1PrintableString(otherValue);
          } else if (prefix.equals("utf8string:")) {
            asn1Value = new Asn1Utf8String(otherValue);
          } else if (prefix.equals("ia5string:")) {
            asn1Value = new Asn1IA5String(otherValue);
          } else { // if (prefix.equals("bmpstring:")) {
            asn1Value = new Asn1BmpString(otherValue);
          }

          try {
            on = OtherName.create(type, asn1Value);
          } catch (CodecException e) {
            throw new PkixException("could not create OtherName", e);
          }
        }

        return GeneralName.ofOtherName(on);
      }
      case GeneralName.tag_rfc822Name:
      case GeneralName.tag_uri:
      case GeneralName.tag_iPAddress:
      case GeneralName.tag_dNSName:
      case GeneralName.tag_registeredID:
      case GeneralName.tag_directoryName:
        return GeneralName.ofTagName(tag, value);
      case GeneralName.tag_ediPartyName: {
        if (value == null) {
          throw new PkixException("invalid ediPartyName: null");
        }

        int idxSep = value.indexOf("=");
        if (idxSep == -1 || idxSep == value.length() - 1) {
          throw new PkixException("invalid ediPartyName " + value);
        }
        String nameAssigner = (idxSep == 0) ? null : value.substring(0, idxSep);
        String partyName = value.substring(idxSep + 1);
        EDIPartyName edi = new EDIPartyName(nameAssigner, partyName);
        return GeneralName.ofEdiPartyName(edi);
      }
      default:
        throw new IllegalStateException("unsupported tag " + tag);
    } // end switch (tag)
  } // method createGeneralName

  private static int getTag(String tagS) throws PkixException {
    try {
      if ("0".equals(tagS) || "othername".equals(tagS)) {
        return 0;
      } else if ("1".equals(tagS) || "email".equals(tagS) || "rfc822".equals(tagS)) {
        return 1;
      } else if ("2".equals(tagS) || "dns".equals(tagS) || "dnsname".equals(tagS)) {
        return 2;
      } else if ("4".equals(tagS) || "dirname".equals(tagS)) {
        return 4;
      } else if ("5".equals(tagS) || "edi".equals(tagS)) {
        return 5;
      } else if ("6".equals(tagS) || "uri".equals(tagS)) {
        return 6;
      } else if ("7".equals(tagS) || "ip".equals(tagS) || "ipaddress".equals(tagS)) {
        return 7;
      } else if ("8".equals(tagS) || "rid".equals(tagS) || "registeredid".equals(tagS)) {
        return 8;
      } else {
        throw new PkixException("unknown tag " + tagS);
      }
    } catch (NumberFormatException ex) {
      throw new PkixException("invalid tag '" + tagS + "'");
    }
  }

  public static String formatCert(X509Cert cert, boolean verbose) {
    return CertUtil.formatCert(CertVariant.ofX509(cert), verbose);
  }

  public static Attribute getAttribute(CertificationRequest csr, Asn1Oid type) {
    Args.notNull(type, "type");
    Attribute.Set0 attrs = notNull(csr, "csr").getAttributes();
    for (int i = 0; i < attrs.size(); i++) {
      Attribute attr = attrs.get(i);
      if (type.equals(attr.getAttrType())) {
        return attr;
      }
    }
    return null;
  } // method getChallengePassword

  public static void assertCsrAndCertMatch(
      CertificationRequest csr, Certificate targetCert, boolean caCertRequired)
      throws XiSecurityException {
    try {
      if (!Arrays.equals(csr.getSubject().getEncoded(), targetCert.getSubject().getEncoded())) {
        throw new XiSecurityException("CSR and certificate do not have the same subject");
      }

      if (!Arrays.equals(csr.getSubjectPKInfo().getEncoded(),
          targetCert.getSubjectPublicKeyInfo().getEncoded())) {
        throw new XiSecurityException(
            "CSR and certificate do not have the same SubjectPublicKeyInfo");
      }

      if (caCertRequired) {
        Extension extn = targetCert.getTBSCertificate().getExtension(
                          ExtensionOIDs.basicConstraints);
        BasicConstraints bc = extn == null ? null : extn.getBasicConstraints();
        if (bc == null || !bc.isCA()) {
          throw new XiSecurityException("targetCert is not a CA certificate");
        }
      }
    } catch (RuntimeException ex) {
      throw new XiSecurityException("error while encoding Subject or SubjectPublicKeyInfo");
    }
  }

  public static byte[] extractCertSubject(byte[] certBytes) {
    return extractCertField(certBytes, "subject");
  }

  public static byte[] extractCertIssuer(byte[] certBytes) {
    return extractCertField(certBytes, "issuer");
  }

  public static long extractCertNotAfter(byte[] certBytes) throws CodecException {
    return extractTime(certBytes, "notAfter");
  }

  private static long extractTime(byte[] certBytes, String fieldName) throws CodecException {
    byte[] bytes = extractCertField(certBytes, fieldName);
    Time time = Time.fromEncoded(bytes);
    return time.time().getEpochSecond();
  }

  private static byte[] extractCertField(byte[] certBytes, String fieldName) {
    try (BufferedInputStream is = new BufferedInputStream(new ByteArrayInputStream(certBytes))) {
      // SEQUENCE of Certificate
      Asn1StreamParser.skipTagLen(is);

      // SEQUENCE OF TBSCertificate
      Asn1StreamParser.skipTagLen(is);

      // #num = 3: version, serialNumber, signature
      int numFields = 3;
      for (int i = 0; i < numFields; i++) {
        Asn1StreamParser.skipField(is);
      }

      // issuer
      if ("issuer".equalsIgnoreCase(fieldName)) {
        return Asn1StreamParser.readBlock(Asn1StreamParser.TAG_CONSTRUCTED_SEQUENCE, is, "issuer");
      } else {
        Asn1StreamParser.skipField(is);
      }

      // Validity
      if ("notBefore".equalsIgnoreCase(fieldName) || "notAfter".equalsIgnoreCase(fieldName)) {
        Asn1StreamParser.skipTagLen(is);

        // notBefore
        if ("notBefore".equalsIgnoreCase(fieldName)) {
          return Asn1StreamParser.readBlock(is, "notBefore");
        } else {
          Asn1StreamParser.skipField(is);
        }

        // notAfter
        if ("notAfter".equalsIgnoreCase(fieldName)) {
          return Asn1StreamParser.readBlock(is, "notAfter");
        } else {
          Asn1StreamParser.skipField(is);
        }
      } else {
        Asn1StreamParser.skipField(is);
      }

      if ("subject".equalsIgnoreCase(fieldName)) {
        return Asn1StreamParser.readBlock(Asn1StreamParser.TAG_CONSTRUCTED_SEQUENCE, is, "subject");
      }
    } catch (IOException e) {
      throw new RuntimeException("invalid certificate", e);
    }

    throw new IllegalArgumentException("unknown fieldName " + fieldName);
  }

  private static String valueToString(Asn1Primitive value) {
    StringBuilder vBuf = new StringBuilder();

    if (value instanceof AbstractAsn1String) { // && !(value instanceof ASN1UniversalString))
      String v = ((AbstractAsn1String)value).getString();
      if (!v.isEmpty() && v.charAt(0) == '#') {
        vBuf.append('\\');
      }

      vBuf.append(v);
    } else {
      vBuf.append('#');
      // -DM Hex.toHexString
      vBuf.append(Hex.encode(value.getEncoded(Asn1Encoding.DER)));
    }

    // Escape in a single linear pass into a fresh builder. The previous implementation escaped by
    // inserting a backslash into the buffer it was scanning (O(n) per insert), so a value of n
    // RFC 4514 special characters - or n leading/trailing spaces - cost ~n^2/2 character moves: a
    // CPU-exhaustion vector for an attacker-supplied large RDN reached via
    // X500Name.toString()/equals()/hashCode(). Output is unchanged.
    int len = vBuf.length();

    // A leading "\#" (produced above when the value begins with '#') is emitted verbatim and the
    // leading-space escaping is suppressed, matching the original phase ordering.
    boolean hashPrefix = len >= 2 && vBuf.charAt(0) == '\\' && vBuf.charAt(1) == '#';

    int firstNonSpace = 0;
    while (firstNonSpace < len && vBuf.charAt(firstNonSpace) == ' ') {
      firstNonSpace++;
    }

    int lastNonSpace = len - 1;
    while (lastNonSpace >= 0 && vBuf.charAt(lastNonSpace) == ' ') {
      lastNonSpace--;
    }

    StringBuilder out = new StringBuilder(len + 16);
    int index = 0;
    if (hashPrefix) {
      out.append("\\#");
      index = 2;
    }

    for (; index < len; index++) {
      char c = vBuf.charAt(index);
      boolean escape;
      switch (c) {
        case ',':
        case '"':
        case '\\':
        case '+':
        case '=':
        case '<':
        case '>':
        case ';':
          escape = true;
          break;
        case ' ':
          // leading spaces escaped only without a "\#" prefix; trailing spaces always escaped.
          escape = (!hashPrefix && index < firstNonSpace) || index > lastNonSpace;
          break;
        default:
          escape = false;
          break;
      }

      if (escape) {
        out.append('\\');
      }

      out.append(c);
    }

    return out.toString();
  }

}
