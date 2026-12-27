// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.asn1.x509.Certificate;
import org.xipki.asn1.x509.CertificateList;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.crl.C509CertificateList;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.pem.PemObject;
import org.xipki.crypto.core.pem.PemReader;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.C509Crl;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.cert.X509Crl;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.CompareUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.PemEncoder;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.cert.CRLException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Set;

import static org.xipki.codec.util.Args.notNull;

/**
 * X509 Util.
 *
 * @author Lijun Liao (xipki)
 */
public class CertUtil {

  private static final Logger LOG = LoggerFactory.getLogger(CertUtil.class);

  private static final byte[] BEGIN_PEM = StringUtil.toUtf8Bytes("-----BEGIN");

  private static final byte[] END_PEM = StringUtil.toUtf8Bytes("-----END");

  private static final byte[] PEM_SEP = StringUtil.toUtf8Bytes("-----");

  private static final String BEGIN_CERTIFICATE = "-----BEGIN CERTIFICATE-----";

  private static final String BEGIN_C509_CERTIFICATE = "-----BEGIN C509 CERTIFICATE-----";

  private static final String END_CERTIFICATE   = "-----END CERTIFICATE-----";

  private static final String END_C509_CERTIFICATE   = "-----END C509 CERTIFICATE-----";

  private CertUtil() {
  }

  public static CertVariant parseCert(File file) throws IOException, CertificateException {
    return parseCert(IoUtil.read(IoUtil.expandFilepath(notNull(file, "file"))));
  }

  public static List<CertVariant> parseCerts(byte[] certsBytes)
      throws IOException, CertificateException {
    try (InputStream is = new ByteArrayInputStream(certsBytes)) {
      return parseCerts(is);
    }
  }

  public static List<CertVariant> parseCerts(File certsFile)
      throws IOException, CertificateException {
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
  public static List<CertVariant> parseCerts(InputStream certsStream)
      throws IOException, CertificateException {
    List<CertVariant> certs = new LinkedList<>();
    try (PemReader pemReader = new PemReader(
        new InputStreamReader(certsStream, StandardCharsets.UTF_8))) {
      PemObject pemObj;
      while ((pemObj = pemReader.readPemObject()) != null) {
        if (PemEncoder.PemLabel.CERTIFICATE.type().equalsIgnoreCase(pemObj.getType())
            || PemEncoder.PemLabel.C509_CERTIFICATE.type().equalsIgnoreCase(pemObj.getType())) {
          certs.add(parseCert(pemObj.getContent()));
        }
      }
    }
    return certs;
  }

  public static CertVariant parseCert(byte[] bytes) throws CertificateEncodingException {
    byte[] certBytes = null;
    if (notNull(bytes, "bytes").length >= BEGIN_PEM.length
        && CompareUtil.areEqual(bytes, 0, BEGIN_PEM, 0, BEGIN_PEM.length)) {
      try (PemReader r = new PemReader(new InputStreamReader(
          new ByteArrayInputStream(bytes), StandardCharsets.UTF_8))) {
        PemObject obj;
        while (true) {
          obj = r.readPemObject();
          if (obj == null) {
            break;
          }

          if (PemEncoder.PemLabel.CERTIFICATE.type().equalsIgnoreCase(obj.getType())
              || PemEncoder.PemLabel.C509_CERTIFICATE.type().equalsIgnoreCase(obj.getType())) {
            certBytes = obj.getContent();
            break;
          }
        }

        if (certBytes == null) {
          throw new CertificateEncodingException("found no certificate");
        }
      } catch (IOException ex) {
        throw new CertificateEncodingException("error while parsing bytes");
      }
    } else {
      certBytes = bytes;
    }

    try {
      byte[] rawBytes = toRawEncoded(certBytes);
      if (rawBytes.length == 0) {
        throw new CertificateEncodingException("empty certificate");
      }
      int byte0 = 0xFF & rawBytes[0];
      if (byte0 == 0x30) {
        return CertVariant.ofX509(new X509Cert(Certificate.fromEncoded(rawBytes), rawBytes));
      } else {
        return CertVariant.ofC509(new C509Cert(C509Certificate.parse(rawBytes), rawBytes));
      }
    } catch (CodecException ex) {
      throw new CertificateEncodingException("error decoding certificate: " + ex.getMessage(), ex);
    }
  }

  public static CsrVariant parseCsr(File file) throws IOException {
    return parseCsr(IoUtil.read(IoUtil.expandFilepath(notNull(file, "file"))));
  }

  public static CsrVariant parseCsr(byte[] csrBytes) throws IOException {
    try {
      byte[] rawBytes = toRawEncoded(csrBytes);
      if (rawBytes.length == 0) {
        throw new IOException("empty CSR");
      }
      int byte0 = 0xFF & rawBytes[0];
      if (byte0 == 0x30) {
        return CsrVariant.ofX509(CertificationRequest.fromEncoded(rawBytes));
      } else {
        return CsrVariant.ofC509(C509CertificationRequest.parse(rawBytes));
      }
    } catch (CodecException ex) {
      throw new IOException("invalid CSR bytes", ex);
    }
  }

  public static byte[] toRawEncoded(byte[] bytes) {
    Args.notNull(bytes, "bytes");
    final int len = bytes.length;

    if (len > 23) {
      // check if PEM encoded
      if (CompareUtil.areEqual(bytes, 0, BEGIN_PEM, 0, BEGIN_PEM.length)) {
        byte[] derBytes = pemToRaw(bytes);
        // malformed PEM: returned as is, decoding it fails in the caller
        return derBytes == null ? bytes : derBytes;
      }
    }

    // check whether base64 encoded
    if (len >= 10 && Base64.getEncoder().containsOnlyValidChars(bytes, 0, 10)) {
      try {
        return Base64.decode(bytes);
      } catch (IllegalArgumentException ex) {
        // not base64 encoded: returned as is, decoding it fails in the caller
      }
    }

    return bytes;
  } // method pemToRaw

  /**
   * Returns the decoded content of the PEM object, or {@code null} if the PEM structure is
   * malformed.
   */
  private static byte[] pemToRaw(byte[] bytes) {
    final int len = bytes.length;

    int base64Start = -1;
    for (int i = BEGIN_PEM.length + 1; i <= len - PEM_SEP.length; i++) {
      if (CompareUtil.areEqual(bytes, i, PEM_SEP, 0, PEM_SEP.length)) {
        base64Start = i + PEM_SEP.length;
        break;
      }
    }

    if (base64Start == -1) {
      return null;
    }

    if (base64Start < len && bytes[base64Start] == '\n') {
      base64Start++;
    }

    int base64End = -1;
    for (int i = len - END_PEM.length - 6; i > base64Start; i--) {
      if (CompareUtil.areEqual(bytes, i, END_PEM, 0, END_PEM.length)) {
        base64End = i - 1;
        break;
      }
    }

    if (base64End == -1) {
      return null;
    }

    if (base64End > base64Start && bytes[base64End - 1] == '\r') {
      base64End--;
    }

    byte[] base64Bytes = new byte[base64End - base64Start + 1];
    System.arraycopy(bytes, base64Start, base64Bytes, 0, base64Bytes.length);
    try {
      return Base64.decode(base64Bytes);
    } catch (IllegalArgumentException ex) {
      return null;
    }
  } // method pemToDer

  public static String toPemCert(CertVariant cert) {
    return StringUtil.toUtf8String(PemEncoder.encode(
        notNull(cert, "cert").getEncoded(), PemEncoder.PemLabel.CERTIFICATE));
  }

  public static CrlVariant parseCrl(File file) throws IOException, CRLException {
    return parseCrl(Files.readAllBytes(IoUtil.expandFilepath(notNull(file, "file")).toPath()));
  }

  public static CrlVariant parseCrl(byte[] encodedCrl) throws CRLException {
    try {
      byte[] encoded = toRawEncoded(notNull(encodedCrl, "encodedCrl"));
      byte[] rawBytes = toRawEncoded(encodedCrl);
      int byte0 = 0xFF & rawBytes[0];
      if (byte0 == 0x30) {
        return CrlVariant.ofX509(new X509Crl(CertificateList.fromEncoded(encoded), encoded));
      } else {
        return CrlVariant.ofC509(new C509Crl(C509CertificateList.parse(rawBytes), encoded));
      }
    } catch (CodecException ex) {
      throw new CRLException("the given one is not a valid X.509 CRL");
    }
  }

  /**
   * Build the certificate path. Cross certificate will not be considered.
   * @param targetCert certificate for which the certificate path will be built
   * @param certs collection of certificates.
   * @return the certificate path
   */
  public static CertVariant[] buildCertPath(CertVariant targetCert, Collection<CertVariant> certs) {
    return buildCertPath(targetCert, certs, true);
  }

  /**
   * Build the certificate path. Cross certificate will not be considered.
   * @param targetCert certificate for which the certificate path will be built
   * @param certs collection of certificates.
   * @param includeTargetCert whether to include {@code targetCert} in the result.
   * @return the certificate path
   */
  public static CertVariant[] buildCertPath(
      CertVariant targetCert, Collection<CertVariant> certs, boolean includeTargetCert) {
    return buildCertPath(targetCert, certs, null, includeTargetCert);
  }

  public static CertVariant[] buildCertPath(
      CertVariant targetCert, Collection<CertVariant> certs,
      Collection<CertVariant> trustanchors, boolean includeTargetCert) {
    Args.notNull(targetCert, "cert");

    if (trustanchors == null) {
      trustanchors = Collections.emptySet();
    }

    if (!trustanchors.isEmpty()) {
      Set<CertVariant> coll = certs == null ? new HashSet<>() : new HashSet<>(certs);

      coll.addAll(trustanchors);
      certs = coll;
    }

    List<CertVariant> certChain = new LinkedList<>();
    certChain.add(targetCert);
    if (certs != null && !targetCert.isSelfSigned()) {
      while (true) {
        CertVariant caCert = getCaCertOf(certChain.get(certChain.size() - 1), certs);
        if (caCert == null) {
          break;
        }

        certChain.add(caCert);
        if (caCert.isSelfSigned() || trustanchors.contains(caCert)) {
          // reaches root self-signed certificate or trustanchor
          break;
        }
      }
    }

    if (!trustanchors.isEmpty()) {
      if (!trustanchors.contains(certChain.get(certChain.size() - 1))) {
        return null;
      }
    }

    final int n = certChain.size();
    if (n == 1) {
      return includeTargetCert ? certChain.toArray(new CertVariant[0]) : null;
    }

    if (!includeTargetCert) {
      certChain.remove(0);
    }

    return certChain.toArray(new CertVariant[0]);
  } // method buildCertPath

  public static String encodePemCertificates(CertVariant[] certchain) {
    if (CollectionUtil.isEmpty(certchain)) {
      return null;
    }

    StringBuilder sb = new StringBuilder();
    for (CertVariant c : certchain) {
      sb.append(StringUtil.toUtf8String(c.pemEncode()));
    }
    return sb.toString();
  }


  public static String encodePemCertificate(byte[] certBytes, PemEncoder.PemLabel pemLabel) {
    Args.notNull(certBytes, "certBytes");
    return StringUtil.toUtf8String(PemEncoder.encode(certBytes, pemLabel));
  }

  public static String encodePemCertificates(byte[][] certchain, PemEncoder.PemLabel pemLabel) {
    if (CollectionUtil.isEmpty(certchain)) {
      return null;
    }

    StringBuilder sb = new StringBuilder();
    for (byte[] bytes : certchain) {
      sb.append(StringUtil.toUtf8String(PemEncoder.encode(bytes, pemLabel)));
    }
    return sb.toString();
  }

  public static List<CertVariant> listPemCertificates(String encodedCerts)
      throws CertificateException, IOException {
    List<CertVariant> certs = new LinkedList<>();
    try (BufferedReader reader = new BufferedReader(new StringReader(encodedCerts));
        ByteArrayOutputStream bout = new ByteArrayOutputStream()) {
      String line;
      while ((line = reader.readLine()) != null) {
        if (BEGIN_CERTIFICATE.equals(line) || BEGIN_C509_CERTIFICATE.equals(line)) {
          bout.reset();
        } else if (END_CERTIFICATE.equals(line) || END_C509_CERTIFICATE.equals(line)) {
          certs.add(parseCert(bout.toByteArray()));
          bout.reset();
        } else {
          bout.write(StringUtil.toUtf8Bytes(line));
        }
      }
    }
    return certs;
  }

  private static CertVariant getCaCertOf(CertVariant cert, Collection<CertVariant> caCerts) {
    if (notNull(cert, "cert").isSelfSigned()) {
      return null;
    }

    for (CertVariant caCert : caCerts) {
      if (!issues(caCert, cert)) {
        continue;
      }

      try {
        cert.verify(caCert.publicKey());
        return caCert;
      } catch (Exception ex) {
        LOG.warn("could not verify certificate: {}", ex.getMessage());
      }
    }

    return null;
  }

  public static boolean issues(CertVariant issuerCert, CertVariant cert) {
    Args.notNull(cert, "cert");
    if (issuerCert == null) {
      return false;
    }

    if (issuerCert.hasX509() != cert.hasX509()) {
      return false;
    }

    long issuerNotBefore = issuerCert.notBefore().toEpochMilli();
    long issuerNotAfter  = issuerCert.notAfter().toEpochMilli();
    long notBefore = cert.notBefore().toEpochMilli();
    boolean issues = notBefore <= issuerNotAfter && notBefore >= issuerNotBefore;
    if (!issues) {
      return false;
    }

    // check basicConstraints
    int pathLen = notNull(issuerCert, "issuerCert").basicConstraints();
    if (pathLen == -1) {
      // issuerCert is not a CA certificate
      return false;
    }

    // assert issuerCert.pathLen > cert.pathLen
    if (pathLen != Integer.MAX_VALUE) {
      if (pathLen <= cert.basicConstraints()) {
        return false;
      }
    }

    if (issuerCert.hasX509()) {
      issues = issuerCert.x509Cert().subject().equals(cert.x509Cert().issuer());
    } else {
      issues = issuerCert.c509Cert().subject().equals(cert.c509Cert().issuer());
    }

    if (issues) {
      byte[] ski = issuerCert.subjectKeyId();
      byte[] aki = cert.authorityKeyId();
      if (ski != null && aki != null) {
        issues = Arrays.equals(ski, aki);
      }
    }

    return issues;
  } // method issues

  public static String cutText(String text, int maxLen) {
    if (notNull(text, "text").length() <= maxLen) {
      return text;
    }
    return StringUtil.concat(text.substring(0, maxLen - 13), "...skipped...");
  }

  public static List<CertVariant> parseCerts(List<FileOrBinary> certsConf)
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
  public static List<CertVariant> parseCerts(List<FileOrBinary> certsConf, String basedir)
      throws InvalidConfException {
    if (CollectionUtil.isEmpty(certsConf)) {
      return Collections.emptyList();
    }

    List<CertVariant> certs = new ArrayList<>(certsConf.size());

    for (FileOrBinary m : certsConf) {
      try {
        CertVariant cert = parseCert(m.readContent(basedir));
        certs.add(cert);
      } catch (CertificateException | IOException ex) {
        String msg = "could not parse the certificate";
        if (m.file() != null) {
          msg += " " + m.file();
        }
        throw new InvalidConfException(msg, ex);
      }
    }

    return certs;
  }

  public static String formatCert(CertVariant cert, boolean verbose) {
    if (cert == null) {
      return "  null";
    }

    StringBuilder sb = new StringBuilder(verbose ? 2000 : 100);
    if (!verbose) {
      sb.append("  issuer:       ").append(cert.issuerText()).append('\n');
      sb.append("  serialNumber: ").append(LogUtil.formatCsn(cert.serialNumber())).append('\n');
      sb.append("  subject:      ").append(cert.subjectText()).append('\n');
      sb.append("  notBefore:    ").append(cert.notBefore()).append("\n");
      sb.append("  notAfter:     ").append(cert.notAfter());
    } else {
      sb.append(cert.toString(1));
      sb.append("\n  encoded:      ").append(Base64.getNoPaddingEncoder()
          .encodeToString(cert.getEncoded()));
    }

    return sb.toString();
  } // method formatCert

}
