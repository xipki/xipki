// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.mtc;

import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.asn1.x509.Validity;
import org.xipki.codec.asn1.*;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;

/**
 * The TBSCertificate object.
 * <pre>
 * TBSCertificateLogEntry ::= SEQUENCE {
 *     version               [0] EXPLICIT Version DEFAULT v1,
 *     issuer                    Name,
 *     validity                  Validity,
 *     subject                   Name,
 *     subjectPublicKeyAlgorithm AlgorithmIdentifier{PUBLIC-KEY,
 *                                   {PublicKeyAlgorithms}},
 *     subjectPublicKeyInfoHash  OCTET STRING,
 *     issuerUniqueID        [1] IMPLICIT UniqueIdentifier OPTIONAL,
 *     subjectUniqueID       [2] IMPLICIT UniqueIdentifier OPTIONAL,
 *     extensions            [3] EXPLICIT Extensions{{CertExtensions}}
 *                                            OPTIONAL
 * }
 * </pre>
 * <p>
 * Note: issuerUniqueID and subjectUniqueID are both deprecated by the IETF. This class
 * will parse them, but you really shouldn't be creating new ones.
 *
 * @author Lijun Liao (xipki)
 */
public class TBSCertificateLogEntry extends Asn1Encodable {

  public static class V1Generator {

    private X500Name issuer;
    private Instant startDate;
    private Instant endDate;
    private X500Name subject;
    private AlgorithmIdentifier subjectPublicKeyAlgorithm;
    private Asn1OctetString subjectPublicKeyInfoHash;
    private Extensions extensions;

    public V1Generator() {
    }

    public void setIssuer(X500Name issuer) {
      this.issuer = issuer;
    }

    public void setStartDate(Instant startDate) {
      this.startDate = startDate;
    }

    public void setEndDate(Instant endDate) {
      this.endDate = endDate;
    }

    public void setSubject(X500Name subject) {
      this.subject = subject;
    }

    public X500Name getSubject() {
      return subject;
    }

    public void setSubjectPublicKeyAlgorithm(AlgorithmIdentifier subjectPublicKeyAlgorithm) {
      this.subjectPublicKeyAlgorithm = subjectPublicKeyAlgorithm;
    }

    public void setSubjectPublicKeyInfoHash(Asn1OctetString pubKeyInfoHash) {
      this.subjectPublicKeyInfoHash = pubKeyInfoHash;
    }

    public void setExtensions(Extensions extensions) {
      this.extensions = extensions;
    }

    public TBSCertificateLogEntry generate() {
      Validity validity = new Validity(startDate, endDate);
      return new TBSCertificateLogEntry(issuer, validity, subject,
          subjectPublicKeyAlgorithm, subjectPublicKeyInfoHash, extensions);
    }

  }

  private final Asn1Integer          version;
  private final X500Name             issuer;
  private final Validity             validity;
  private final X500Name             subject;
  private final AlgorithmIdentifier  subjectPublicKeyAlgorithm;
  private final Asn1OctetString      subjectPublicKeyInfoHash;
  private final Asn1BitString        issuerUniqueID;
  private final Asn1BitString        subjectUniqueID;
  private final Extensions           extensions;

  public TBSCertificateLogEntry(
      X500Name issuer, Validity validity, X500Name subject,
      AlgorithmIdentifier  subjectPublicKeyAlgorithm,
      Asn1OctetString subjectPublicKeyInfoHash, Extensions extensions) {
    this.version = Asn1Integer.ZERO;
    this.issuer = Args.notNull(issuer, "issuer");
    if (issuer.size() == 0) {
      throw new IllegalArgumentException("certificate issuer is an empty distinguished name");
    }

    this.validity = Args.notNull(validity, "validity");
    this.subject = Args.notNull(subject, "subject");
    this.subjectPublicKeyAlgorithm =
        Args.notNull(subjectPublicKeyAlgorithm, "subjectPublicKeyAlgorithm");
    this.subjectPublicKeyInfoHash =
        Args.notNull(subjectPublicKeyInfoHash, "subjectPublicKeyInfoHash");

    this.extensions = extensions;
    this.issuerUniqueID = null;
    this.subjectUniqueID = null;
  }

  /**
   * Builds the log entry of a TBSCertificate (draft-ietf-plants-merkle-tree-certs,
   * section 7.2, step 7): all fields are copied, except that subjectPublicKeyInfo is replaced
   * by its algorithm and the SHA-256 hash of its DER encoding.
   * @param tbs the TBSCertificate.
   * @return the log entry.
   */
  public static TBSCertificateLogEntry of(X509TBSCertificate tbs) {
    SubjectPublicKeyInfo spki = tbs.getSubjectPublicKeyInfo();
    byte[] spkiHash = sha256(spki.getEncoded(Asn1Encoding.DER));
    return new TBSCertificateLogEntry(tbs.getVersion(), tbs.getIssuer(), tbs.getValidity(),
        tbs.getSubject(), spki.getAlgorithm(), new Asn1OctetString(spkiHash),
        tbs.getIssuerUniqueID(), tbs.getSubjectUniqueID(), tbs.getExtensions());
  }

  /**
   * Parses the log entry from the contents octets of its DER encoding, as contained in the
   * MTCLogEntry of the type tbs_cert_entry.
   * @param contents the contents octets.
   * @return the log entry.
   * @throws CodecException if the contents is invalid.
   */
  public static TBSCertificateLogEntry fromContentOctets(byte[] contents) throws CodecException {
    int len = contents.length;
    byte[] lenBytes;
    if (len < 0x80) {
      lenBytes = new byte[] {(byte) len};
    } else if (len < 0x100) {
      lenBytes = new byte[] {(byte) 0x81, (byte) len};
    } else if (len < 0x10000) {
      lenBytes = new byte[] {(byte) 0x82, (byte) (len >> 8), (byte) len};
    } else {
      lenBytes = new byte[] {(byte) 0x83, (byte) (len >> 16), (byte) (len >> 8), (byte) len};
    }

    byte[] der = new byte[1 + lenBytes.length + len];
    der[0] = 0x30; // SEQUENCE
    System.arraycopy(lenBytes, 0, der, 1, lenBytes.length);
    System.arraycopy(contents, 0, der, 1 + lenBytes.length, len);
    return fromAsn1(Asn1Sequence.fromEncoded(der));
  }

  /**
   * Rebuilds the TBSCertificate of this log entry (inverse of {@link #of(X509TBSCertificate)}).
   * @param serialNumber the serial number, derived from the index of the entry.
   * @param signature the signature algorithm, id-alg-mtcProof.
   * @param spki the subject public key info, whose hash is in this entry.
   * @return the TBSCertificate.
   * @throws CodecException if the public key does not match this entry.
   */
  public X509TBSCertificate toTbsCertificate(
      Asn1Integer serialNumber, AlgorithmIdentifier signature, SubjectPublicKeyInfo spki)
      throws CodecException {
    if (!java.util.Arrays.equals(sha256(spki.getEncoded(Asn1Encoding.DER)),
        subjectPublicKeyInfoHash.getOctets())) {
      throw new CodecException("subjectPublicKeyInfo does not match subjectPublicKeyInfoHash");
    }

    if (!spki.getAlgorithm().equals(subjectPublicKeyAlgorithm)) {
      throw new CodecException(
          "subjectPublicKeyInfo does not match subjectPublicKeyAlgorithm");
    }

    if (issuerUniqueID != null || subjectUniqueID != null) {
      throw new CodecException("issuerUniqueID and subjectUniqueID are not supported");
    }

    return new X509TBSCertificate(version.intValueExact(), serialNumber, signature, issuer,
        validity, subject, spki, extensions);
  }

  public static byte[] sha256(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(data);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  public static TBSCertificateLogEntry fromAsn1(Asn1Sequence seq) throws CodecException {
    int size = Args.sequenceSizeMin(seq, "seq", 5);
    int index = 0;

    // version
    Asn1Integer bn = seq.isNotTaggedAt(index, 0) ? Asn1Integer.ZERO
        : seq.getNonNegativeIntegerTaggedAt(index++, true);

    int version = bn.intValueExact();
    if (version < 0 || version > 2) {
      throw new CodecException("invalid version " + version);
    }

    X500Name issuer = X500Name.fromAsn1(seq.getSequenceAt(index++));
    // RFC 5280 sec. 4.1.2.4: certificate issuer MUST be a non-empty DN.
    if (issuer.size() == 0) {
      throw new CodecException("certificate issuer is an empty distinguished name");
    }

    Validity validity = Validity.fromAsn1(seq.getSequenceAt(index++));
    X500Name subject  = X500Name.fromAsn1(seq.getSequenceAt(index++));

    AlgorithmIdentifier subjectPublicKeyAlgorithm =
        AlgorithmIdentifier.fromAsn1(seq.getSequenceAt(index++));

    Asn1OctetString subjectPublicKeyInfoHash = seq.getOctetStringAt(index++);

    Asn1BitString issuerUniqueID = seq.isNotTaggedAt(index, 1) ? null
        : seq.getBitStringTaggedAt(index++, false);

    Asn1BitString subjectUniqueID = seq.isNotTaggedAt(index, 2) ? null
        : seq.getBitStringTaggedAt(index++, false);

    Extensions extensions = seq.isNotTaggedAt(index, 3) ? null
        : Extensions.fromAsn1(seq.getSequenceTaggedAt(index++, true));

    Asn1Util.checkSequenceEnd(index, size);

    return new TBSCertificateLogEntry(bn, issuer, validity, subject,
        subjectPublicKeyAlgorithm, subjectPublicKeyInfoHash,
        issuerUniqueID, subjectUniqueID, extensions);
  }

  private TBSCertificateLogEntry(
      Asn1Integer version, X500Name issuer, Validity validity, X500Name subject,
      AlgorithmIdentifier  subjectPublicKeyAlgorithm,
      Asn1OctetString subjectPublicKeyInfoHash, Asn1BitString issuerUniqueID,
      Asn1BitString subjectUniqueID, Extensions extensions) {
    this.version = version;
    this.issuer = issuer;
    this.validity = validity;
    this.subject = subject;
    this.subjectPublicKeyAlgorithm = subjectPublicKeyAlgorithm;
    this.subjectPublicKeyInfoHash = subjectPublicKeyInfoHash;
    this.issuerUniqueID = issuerUniqueID;
    this.subjectUniqueID = subjectUniqueID;
    this.extensions = extensions;
  }

  public Asn1Integer getVersion() {
    return version;
  }

  public X500Name getIssuer() {
    return issuer;
  }

  public Validity getValidity() {
    return validity;
  }

  public Time getNotBefore() {
    return validity.getNotBefore();
  }

  public Time getNotAfter() {
    return validity.getNotAfter();
  }

  public X500Name getSubject() {
    return subject;
  }

  public AlgorithmIdentifier getSubjectPublicKeyAlgorithm() {
    return subjectPublicKeyAlgorithm;
  }

  public Asn1OctetString getSubjectPublicKeyInfoHash() {
    return subjectPublicKeyInfoHash;
  }

  public Asn1BitString getIssuerUniqueID() {
    return issuerUniqueID;
  }

  public Asn1BitString getSubjectUniqueID() {
    return subjectUniqueID;
  }

  public Extensions getExtensions() {
    return extensions;
  }

  public Extension getExtension(Asn1Oid extensionId) {
    return extensions == null ? null : extensions.getExtension(extensionId);
  }

  public void expandDetails() throws CodecException {
    if (extensions == null) {
      return;
    }

    for (Extension extn : extensions.getEntries()) {
      extn.parseValue();
    }
  }

  public int version() {
    return version.intValueExact();
  }

  public Instant notBefore() {
    return validity.notBefore();
  }

  public Instant notAfter() {
    return validity.notAfter();
  }

  public byte[] issuerUniqueID() {
    return Asn1Util.fromAsn1(issuerUniqueID);
  }

  public byte[] subjectUniqueID() {
    return Asn1Util.fromAsn1(subjectUniqueID);
  }

  @Override
  public Asn1Primitive toAsn1Primitive() {
    Asn1TaggedObject asn1Version = version.hasValue(0) ? null
        : Asn1TaggedObject.newExplicit(0, version);
    return Asn1Sequence.buildIgnoreNull(
        asn1Version, issuer, validity, subject,
        subjectPublicKeyAlgorithm, subjectPublicKeyInfoHash,
        (issuerUniqueID == null) ? null : Asn1TaggedObject.newImplicit(1, issuerUniqueID),
        (subjectUniqueID == null) ? null : Asn1TaggedObject.newImplicit(2, subjectUniqueID),
        (extensions == null) ? null : Asn1TaggedObject.newExplicit(3, extensions));
  }

  @Override
  protected String getTitle() {
    return "TBSCertificateLogEntry";
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    version.toStringNoLineSep(buf, indentLevel, "version", true);
    subjectPublicKeyAlgorithm.toStringWithLineSep(buf, indentLevel,
        "subjectPublicKeyAlgorithm", true);
    issuer.toStringNoLineSep(buf, indentLevel, "issuer", true);
    validity.toString(buf, indentLevel).append("\n");
    subject.toStringNoLineSep(buf, indentLevel, "subject", true);
    subjectPublicKeyInfoHash.toStringWithLineSep(buf, indentLevel,
        "subjectPublicKeyInfoHash", true);

    if (issuerUniqueID != null) {
      issuerUniqueID.toStringNoLineSep(buf, indentLevel, "issuerUniqueID", true);
    }

    if (subjectUniqueID != null) {
      subjectUniqueID.toStringNoLineSep(buf, indentLevel, "subjectUniqueID", true);
    }

    if (extensions != null) {
      extensions.toStringWithLineSep(buf, indentLevel, "extensions", true);
    }

    return deleteLastNewLine(buf);
  }

}
