// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.c509.cert.C509CertificateBuilder;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509RdnAttribute;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ctrl.ExtensionsControl;
import org.xipki.ca.api.profile.ctrl.SubjectDnSpec;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.util.TripleState;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.conf.FileOrValue;
import org.xipki.util.misc.CollectionUtil;

import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * CA Util.
 *
 * @author Lijun Liao (xipki)
 */
public class CaUtil {

  /**
   * Checks the DBSCHEMA entry CERTFORMAT of a database: absent or X509 for X.509, C509 for
   * C509. It must be the certificate format of this CA.
   *
   * @param dbSchema the entries of the table DBSCHEMA.
   * @param dbDescription description of the database, used in the error message.
   * @return the error message, or {@code null} if the format is correct.
   */
  public static CertFormat checkCertFormat(Map<String, String> dbSchema, String dbDescription)
      throws CaMgmtException {
    String value = dbSchema == null ? null : dbSchema.get("CERTFORMAT");
    if (value == null || "X509".equalsIgnoreCase(value)) {
      return CertFormat.X509;
    } else if ("C509".equalsIgnoreCase(value)) {
      return CertFormat.C509;
    } else {
      throw new CaMgmtException(
          "invalid CERTFORMAT '" + value + "' in table DBSCHEMA of " + dbDescription
          + ", expected X509 or C509");
    }
  }

  /**
   * Checks whether the CRL control can be applied to CRLs of the given format: the entries of a
   * C509 CRL have no invalidity date.
   */
  public static void checkCrlControl(CertFormat certFormat, CrlControl control)
      throws InvalidConfException {
    if (certFormat == CertFormat.C509 && control != null
        && control.invalidityDateMode() == TripleState.required) {
      throw new InvalidConfException("CRL control: " + CrlControl.KEY_INVALIDITY_DATE
          + "=required is not possible, a C509 CRL has no invalidity date");
    }
  }

  private static final String id_ce_prefix = "2.5.29.";

  private static final String id_pen_prefix = "1.3.6.1.4.1.";

  private static final List<ExtensionID> SORTED_EXTENSIONS;

  static {
    SORTED_EXTENSIONS = List.of(
        ExtensionID.subjectKeyIdentifier,   ExtensionID.authorityKeyIdentifier,
        ExtensionID.basicConstraints,       ExtensionID.keyUsage,
        ExtensionID.extendedKeyUsage,       ExtensionID.privateKeyUsagePeriod,
        ExtensionID.subjectAlternativeName, ExtensionID.issuerAltName,
        ExtensionID.authorityInfoAccess,    ExtensionID.crlDistributionPoints,
        ExtensionID.freshestCRL,            ExtensionID.certificatePolicies,
        ExtensionID.qcStatements,           ExtensionID.nameConstraints,
        ExtensionID.policyConstraints,      ExtensionID.policyMappings,
        ExtensionID.subjectInfoAccess,      ExtensionID.subjectDirectoryAttributes);
  }

  private CaUtil() {
  }

  public static void addX509Extensions(
      ExtensionValues extensionValues, X509Certificate.V3CertBuilder certBuilder,
      ExtensionsControl control) throws GenerationException {
    for (ExtensionID type : sortExtensionTypes(extensionValues, control)) {
      ExtensionValueBundle value = extensionValues.removeExtensionValue(type);
      certBuilder.addExtension(Extension.createNoParse(
          type.id().nonNullOid(), value.isCritical(), value.value().x509()));
    }
  }

  public static void addC509Extensions(
      ExtensionValues extensionValues, C509CertificateBuilder certBuilder,
      ExtensionsControl control) {
    for (ExtensionID type : sortExtensionTypes(extensionValues, control)) {
      ExtensionValueBundle value = extensionValues.removeExtensionValue(type);
      certBuilder.extension(type.id().nonNullLongId(), value.isCritical(), value.value().c509());
    }
  }

  /**
   * Returns the types of the extensions in the order in which they are added to the certificate.
   */
  static Collection<ExtensionID> sortExtensionTypes(
      ExtensionValues extensionValues, ExtensionsControl control) {
    if (extensionValues == null) {
      return List.of();
    }

    Set<ExtensionID> types = extensionValues.getExtensionTypes();
    Set<ExtensionID> sorted = new LinkedHashSet<>(
        control.isKeepOrder() ? control.types() : SORTED_EXTENSIONS);
    sorted.retainAll(types);

    if (control.isKeepOrder()) {
      return sorted;
    }

    // the remaining extensions: 1. id-ce, 2. non-PEN, 3. PEN.
    // A C509 extension may have no OID.
    for (ExtensionID type : types) {
      if (type.id().hasOid() && type.id().oid().getId().startsWith(id_ce_prefix)) {
        sorted.add(type);
      }
    }

    for (ExtensionID type : types) {
      if (type.id().hasOid() && !type.id().oid().getId().startsWith(id_pen_prefix)) {
        sorted.add(type);
      }
    }

    sorted.addAll(types);
    return sorted;
  }

  @SafeVarargs
  public static <T> List<T> asModifiableList(T... a) {
    List<T> list = new ArrayList<>(a.length);
    list.addAll(Arrays.asList(a));
    return list;
  }

  public static NameVariant sortName(NameVariant name) {
    if (name.hasX509()) {
      List<RDN> requestedRdns = name.x509().getRDNs();
      List<RDN> rdns = new LinkedList<>();

      List<Asn1Oid> sortedDNs = SubjectDnSpec.getForwardDNs().stream()
          .map(dn -> dn.id().nonNullOid())
          .collect(Collectors.toList());

      for (Asn1Oid type : sortedDNs) {
        RDN[] thisRdns = getC509Rdns(requestedRdns, type);
        if (thisRdns == null || thisRdns.length == 0) {
          continue;
        }

        rdns.addAll(Arrays.asList(thisRdns));
      }

      // add all remaining RDNs
      for (RDN rdn : requestedRdns) {
        Asn1Oid type = rdn.getFirst().getType();
        if (!sortedDNs.contains(type)) {
          rdns.add(rdn);
        }
      }

      return NameVariant.ofX509(new X500Name(rdns.toArray(new RDN[0])));
    } else {
      List<C509RdnAttribute> rdns = new LinkedList<>();

      List<Long> sortedDNs = SubjectDnSpec.getForwardDNs().stream()
          .map(dn -> dn.id().nonNullLongId())
          .collect(Collectors.toList());

      C509Name c509Name = name.c509();
      for (long type : sortedDNs) {
        C509RdnAttribute[] thisRdns = c509Name.getAttribute(type);
        if (thisRdns == null || thisRdns.length == 0) {
          continue;
        }

        rdns.addAll(Arrays.asList(thisRdns));
      }

      // add all remaining RDNs
      for (long attrType : c509Name.attributeTypes()) {
        if (sortedDNs.contains(attrType)) {
          continue;
        }

        C509RdnAttribute[] array = c509Name.getAttribute(attrType);
        rdns.addAll(Arrays.asList(array));
      }

      return NameVariant.ofC509(new C509Name(rdns));
    }
  }

  private static RDN[] getC509Rdns(List<RDN> rdns, Asn1Oid type) {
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

  public static String canonicalizeSignerConf(String signerConf, String basedir)
      throws CaMgmtException {
    if (!signerConf.contains("file:") && !signerConf.contains("base64:")) {
      return signerConf;
    }

    ConfPairs pairs = new ConfPairs(signerConf);

    String algo = pairs.value("algo");
    if (algo != null) {
      try {
        algo = SignAlgo.ofName(algo).jceName();
      } catch (NoSuchAlgorithmException ex) {
        throw new CaMgmtException(ex);
      }
      pairs.putPair("algo", algo);
    }

    String keystoreConf = pairs.value("keystore");

    byte[] ksBytes;
    if (StringUtil.startsWithIgnoreCase(keystoreConf, "file:")) {
      String keystoreFile = keystoreConf.substring("file:".length());
      try {
        ksBytes = IoUtil.read(basedir, keystoreFile);
      } catch (IOException ex) {
        throw new CaMgmtException("IOException: " + ex.getMessage(), ex);
      }
    } else if (StringUtil.startsWithIgnoreCase(keystoreConf, "base64:")) {
      ksBytes = Base64.decode(keystoreConf.substring("base64:".length()));
    } else {
      return signerConf;
    }

    pairs.putPair("keystore", "base64:" + Base64.encodeToString(ksBytes));
    return pairs.getEncoded();
  } // method canonicalizeSignerConf

  /**
   * If the content has less than 256 chars, then returns a {@link FileOrValue}
   * with text content, otherwise, the content is written to the zipStream and
   * a {@link FileOrValue}, with file name pointing to the location in the
   * ZIP file, is returned.
   * <p>
   * The specified stream remains open after this method returns.
   * @param content
   *        the content
   * @param zipStream
   *        the ZIP output stream
   * @param fileName
   *        the file name in the ZIP stream when writing to the ZIp stream.
   * @return a {@link FileOrBinary} with the content or fileName as value.
   * @throws IOException
   *         if IO error occurs when writing to the ZIP output stream.
   */
  public static FileOrValue createFileOrValue(
      ZipOutputStream zipStream, String content, String fileName) throws IOException {
    if (StringUtil.isBlank(content)) {
      return null;
    }

    FileOrValue ret;
    if (content.length() < 256) {
      ret = FileOrValue.ofValue(content);
    } else {
      ret = FileOrValue.ofFile(fileName);
      ZipEntry certZipEntry = new ZipEntry(fileName);
      zipStream.putNextEntry(certZipEntry);
      try {
        zipStream.write(StringUtil.toUtf8Bytes(content));
      } finally {
        zipStream.closeEntry();
      }
    }
    return ret;
  } // method createFileOrValue

  /**
   * If the content of the decoded b64Content is less than 256 bytes, then
   * returns a {@link FileOrBinary} with binary content, otherwise, the content
   * is written to the zipStream and a {@link FileOrBinary}, with file name
   * pointing to the location in the ZIP file, is returned.s
   * <p/>
   *
   * The specified stream remains open after this method returns.
   * @param b64Content
   *        the BASE64-encoded content
   * @param zipStream
   *        the ZIP output stream
   * @param fileName
   *        the file name in the ZIP stream when writing to the ZIp stream.
   * @return a {@link FileOrBinary} with the content or fileName as value.
   * @throws IOException
   *         if IO error occurs when writing to the ZIP output stream.
   */
  public static FileOrBinary createFileOrBase64Value(
      ZipOutputStream zipStream, String b64Content, String fileName) throws IOException {
    if (StringUtil.isBlank(b64Content)) {
      return null;
    }

    return createFileOrBinary(zipStream, Base64.decode(b64Content), fileName);
  } // method createFileOrBase64Value

  /**
   * If the content is less than 256 bytes, then returns a {@link FileOrBinary}
   * with binary content, otherwise, the content is written to the zipStream
   * and a {@link FileOrBinary}, with file name pointing to the location in the
   * ZIP file, is returned.
   * <p>
   * The specified stream remains open after this method returns.
   * @param content
   *        the content
   * @param zipStream
   *        the ZIP output stream
   * @param fileName
   *        the file name in the ZIP stream when writing to the ZIp stream.
   * @return a {@link FileOrBinary} with the content or fileName as value.
   * @throws IOException
   *         if IO error occurs when writing to the ZIP output stream.
   */
  public static FileOrBinary createFileOrBinary(
      ZipOutputStream zipStream, byte[] content, String fileName) throws IOException {
    if (content == null || content.length == 0) {
      return null;
    }

    FileOrBinary ret;
    if (content.length < 256) {
      ret = FileOrBinary.ofBinary(content);
    } else {
      ret = FileOrBinary.ofFile(fileName);
      ZipEntry certZipEntry = new ZipEntry(fileName);
      zipStream.putNextEntry(certZipEntry);
      try {
        zipStream.write(content);
      } finally {
        zipStream.closeEntry();
      }
    }
    return ret;
  } // method createFileOrBinary

  public static List<String> getPermissions(int permission) {
    List<String> list = new LinkedList<>();
    if (PermissionConstants.ALL == permission) {
      list.add(PermissionConstants.getTextForCode(permission));
    } else {
      for (Integer code : PermissionConstants.getPermissions()) {
        if ((permission & code) != 0) {
          list.add(PermissionConstants.getTextForCode(code));
        }
      }
    }

    return list;
  } // method getPermissions

  public static String encodeCertchain(List<CertVariant> certs) {
    return CertUtil.encodePemCertificates(certs.toArray(new CertVariant[0]));
  }

  public static List<CertVariant> buildCertChain(CertVariant targetCert, List<CertVariant> certs)
      throws CaMgmtException {
    CertVariant[] certchain = CertUtil.buildCertPath(targetCert, certs, false);
    if (certchain == null || certs.size() != certchain.length) {
      throw new CaMgmtException("could not build certchain containing all specified certs");
    }
    return Arrays.asList(certchain);
  } // method buildCertChain

  public static CertVariant parseCert(byte[] encodedCert) throws CaMgmtException {
    try {
      return CertUtil.parseCert(encodedCert);
    } catch (CertificateException ex) {
      throw new CaMgmtException("could not parse certificate", ex);
    }
  } // method parseCert

}
