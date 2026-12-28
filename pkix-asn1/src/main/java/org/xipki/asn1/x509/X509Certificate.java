// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509;

import org.xipki.asn1.x500.X500Name;
import org.xipki.codec.asn1.*;
import org.xipki.codec.crypto.AtomicContentSigner;
import org.xipki.codec.crypto.ContentVerifier;
import org.xipki.codec.crypto.ContentVerifierFactory;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.AuthorityKeyIdentifierMode;
import org.xipki.codec.util.TripleState;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.codec.x509.OIDs;

import java.math.BigInteger;
import java.security.SignatureException;
import java.security.cert.CertificateEncodingException;
import java.time.Instant;
import java.util.List;

/**
 * An X509Certificate structure.
 * <pre>
 *  Certificate ::= SEQUENCE {
 *      tbsCertificate          TBSCertificate,
 *      signatureAlgorithm      AlgorithmIdentifier,
 *      signature               BIT STRING
 *  }
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public class X509Certificate extends Asn1Encodable {

  /**
   * Produce an X.509 Version 3 certificate.
   */
  public static class V3CertBuilder {

    private final X509TBSCertificate.V3Generator tbsGen;
    private final Extensions.Generator extGenerator;

    private X509Certificate issuer;
    private AuthorityKeyIdentifierMode akiMode = AuthorityKeyIdentifierMode.KEY_ID;
    private TripleState issuerAltName = TripleState.forbidden;
    private GeneralNames issuerAltNameValue;

    public V3CertBuilder(
        BigInteger serial, Instant notBefore, Instant notAfter,
        X500Name subject, SubjectPublicKeyInfo publicKeyInfo) {
      Args.notNull(serial, "serial");
      Args.notNull(notBefore, "notBefore");
      Args.notNull(notAfter, "notAfter");
      Args.notNull(subject, "subject");
      Args.notNull(publicKeyInfo, "publicKeyInfo");

      tbsGen = new X509TBSCertificate.V3Generator();
      tbsGen.setSerialNumber(new Asn1Integer(serial));
      tbsGen.setStartDate(notBefore);
      tbsGen.setEndDate(notAfter);
      tbsGen.setSubject(subject);
      tbsGen.setSubjectPublicKeyInfo(publicKeyInfo);
      extGenerator = new Extensions.Generator();
    }

    /**
     * Sets the issuer certificate; without it the certificate is self-signed.
     */
    public V3CertBuilder issuedBy(X509Certificate issuer) {
      this.issuer = issuer;
      return this;
    }

    public V3CertBuilder akiMode(AuthorityKeyIdentifierMode akiMode) {
      this.akiMode = Args.notNull(akiMode, "akiMode");
      return this;
    }

    /**
     * Whether to copy the subject alternative name of the issuer as issuer alternative name.
     */
    public V3CertBuilder issuerAltName(TripleState mode) {
      return issuerAltName(mode, null);
    }

    /**
     * Whether to add the issuer alternative name.
     *
     * @param mode whether to add the issuer alternative name.
     * @param value the issuer alternative name. If {@code null}, the subject alternative name of
     *        the issuer certificate is used. Also used for a self-signed certificate.
     * @return this builder.
     */
    public V3CertBuilder issuerAltName(TripleState mode, GeneralNames value) {
      this.issuerAltName = Args.notNull(mode, "mode");
      this.issuerAltNameValue = value;
      return this;
    }

    public boolean hasExtensions() {
      return extGenerator.hasExtensions();
    }

    public boolean hasExtension(Asn1Oid oid) {
      return extGenerator.hasExtension(oid);
    }

    public Extension getExtension(Asn1Oid oid) {
      return extGenerator.getExtension(oid);
    }

    public V3CertBuilder addExtension(Extension extension) throws GenerationException {
      Asn1Oid id = extension.getExtnId();
      if (id.equals(ExtensionOIDs.authorityKeyIdentifier)
          || id.equals(ExtensionOIDs.issuerAlternativeName)) {
        throw new IllegalArgumentException(
            "Adding extension " + OIDs.getName(id) + " is not allowed");
      }

      extGenerator.addExtension(Args.notNull(extension, "extension"));
      return this;
    }

    public V3CertBuilder replaceExtension(Extension extension){
      Asn1Oid id = extension.getExtnId();
      if (id.equals(ExtensionOIDs.authorityKeyIdentifier)
          || id.equals(ExtensionOIDs.issuerAlternativeName)) {
        throw new IllegalArgumentException(
            "replacing extension " + OIDs.getName(id) + " is not allowed");
      }

      extGenerator.replaceExtension(Args.notNull(extension, "extension"));
      return this;
    }

    public V3CertBuilder removeExtension(Asn1Oid oid) {
      extGenerator.removeExtension(oid);
      return this;
    }

    public X509Certificate build(AtomicContentSigner signer) throws GenerationException {
      AlgorithmIdentifier sigAlgID = signer.x509Algorithm();
      tbsGen.setIssuer(issuer != null ? issuer.getSubject() : tbsGen.getSubject());
      tbsGen.setSignature(sigAlgID);

      if (issuer != null) {
        Extension aki = authorityKeyId();
        if (aki != null) {
          // replace: build may be called more than once (precertificate and certificate)
          extGenerator.replaceExtension(aki);
        }
      }

      if (issuerAltName != TripleState.forbidden) {
        GeneralNames ian = issuerAltNameValue;
        if (ian == null && issuer != null) {
          Extension san = issuer.getExtension(ExtensionOIDs.subjectAlternativeName);
          ian = san == null ? null : san.getSubjectAlternativeName();
        }

        if (ian != null) {
          extGenerator.replaceExtension(Extension.ofIssuerAlternativeName(false, ian));
        } else if (issuerAltName == TripleState.required) {
          throw new GenerationException("could not add required extension IssuerAltName: "
              + "the issuer has no subject alternative name");
        }
      }

      try {
        if (extGenerator.hasExtensions()) {
          tbsGen.setExtensions(extGenerator.build());
        }
        X509TBSCertificate tbsCert = tbsGen.generateTBSCertificate();
        byte[] signature = signer.atomicX509Sign(tbsCert.getEncoded());
        return new X509Certificate(tbsCert, sigAlgID, new Asn1BitString(signature));
      } catch (SignatureException | CodecException e) {
        throw new GenerationException("cannot produce certificate signature", e);
      }
    }

    private Extension authorityKeyId() {
      if (akiMode == AuthorityKeyIdentifierMode.NONE) {
        return null;
      }

      byte[] keyId = null;
      if (akiMode != AuthorityKeyIdentifierMode.ISSUER_AND_SERIAL) {
        Extension ski = issuer.getExtension(ExtensionOIDs.subjectKeyIdentifier);
        keyId = (ski == null) ? null : ski.subjectKeyIdentifier();
        if (keyId == null) {
          throw new IllegalStateException("the issuer certificate has no subject key identifier");
        }
      }

      AuthorityKeyIdentifier value = (akiMode == AuthorityKeyIdentifierMode.KEY_ID)
          ? new AuthorityKeyIdentifier(keyId)
          : new AuthorityKeyIdentifier(keyId,
              new GeneralNames(GeneralName.ofDirectoryName(issuer.getSubject())),
              issuer.serialNumber());
      return Extension.ofAuthorityKeyIdentifier(false, value);
    }

  }
  /**
   * SEQUENCE OF Certificate
   */
  public static class Seq0 extends AbstractSeq0<X509Certificate> {

    public Seq0(X509Certificate... entries) {
      super(entries);
    }

    public Seq0(List<X509Certificate> entries) {
      super(entries);
    }

    protected Seq0(Asn1Sequence seq) throws CodecException {
      super(seq);
    }

    public static Seq0 fromAsn1(Asn1Sequence seq) throws CodecException {
      return new Seq0(seq);
    }

    @Override
    protected X509Certificate newType(AbstractAsn1Collection coll, int index) throws CodecException {
      return X509Certificate.fromAsn1(coll.getSequenceAt(index));
    }

  }

  /**
   * SEQUENCE SIZE (1..MAX) OF Certificate
   */
  public static class Seq1 extends AbstractSeq1<X509Certificate> {

    public Seq1(X509Certificate... entries) {
      super(entries);
    }

    public Seq1(List<X509Certificate> entries) {
      super(entries);
    }

    protected Seq1(Asn1Sequence seq) throws CodecException {
      super(seq);
    }

    public static Seq1 fromAsn1(Asn1Sequence seq) throws CodecException {
      return new Seq1(seq);
    }

    @Override
    protected X509Certificate newType(AbstractAsn1Collection coll, int index) throws CodecException {
      return X509Certificate.fromAsn1(coll.getSequenceAt(index));
    }

  }

  private final X509TBSCertificate tbsCertificate;
  private final AlgorithmIdentifier signatureAlgorithm;
  private final Asn1BitString signature;

  public static X509Certificate fromEncoded(byte[] encoded) throws CodecException {
    return fromAsn1(Asn1Sequence.fromEncoded(encoded));
  }

  public static X509Certificate fromJceCert(java.security.cert.X509Certificate cert) throws CertificateEncodingException {
    try {
      return fromEncoded(cert.getEncoded());
    } catch (CodecException e) {
      throw new CertificateEncodingException(e);
    }
  }

  public static X509Certificate fromAsn1(Asn1Sequence seq) throws CodecException {
    Args.sequenceSizeEquals(seq, "seq", 3);
    X509TBSCertificate tbsCert = X509TBSCertificate.fromAsn1(seq.getSequenceAt(0));
    AlgorithmIdentifier sigAlgId = AlgorithmIdentifier.fromAsn1(seq.getSequenceAt(1));
    Asn1BitString sig = seq.getBitStringAt(2);
    return new X509Certificate(tbsCert, sigAlgId, sig);
  }

  public X509Certificate(X509TBSCertificate tbsCert, AlgorithmIdentifier sigAlgId,
                         Asn1BitString signature) {
    this.tbsCertificate = Args.notNull(tbsCert, "tbsCert");
    this.signatureAlgorithm = Args.notNull(sigAlgId, "sigAlgId");
    this.signature = Args.notNull(signature, "signature");
  }

  public X509TBSCertificate getTBSCertificate() {
    return tbsCertificate;
  }

  public Asn1Integer getVersion() {
    return tbsCertificate.getVersion();
  }

  public Time getNotBefore() {
    return tbsCertificate.getNotBefore();
  }

  public Time getNotAfter() {
    return tbsCertificate.getNotAfter();
  }

  public X500Name getIssuer() {
    return tbsCertificate.getIssuer();
  }

  public X500Name getSubject() {
    return tbsCertificate.getSubject();
  }

  public SubjectPublicKeyInfo getSubjectPublicKeyInfo() {
    return tbsCertificate.getSubjectPublicKeyInfo();
  }

  public Validity getValidity() {
    return tbsCertificate.getValidity();
  }

  public Extensions getExtensions() {
    return tbsCertificate.getExtensions();
  }

  public AlgorithmIdentifier getSignatureAlgorithm() {
    return signatureAlgorithm;
  }

  public Asn1BitString getSignature() {
    return signature;
  }

  public Asn1Integer getSerialNumber() {
    return tbsCertificate.getSerialNumber();
  }

  public Asn1BitString getIssuerUniqueID() {
    return tbsCertificate.getIssuerUniqueID();
  }

  public Asn1BitString getSubjectUniqueID() {
    return tbsCertificate.getSubjectUniqueID();
  }

  public int version() {
    return tbsCertificate.version();
  }

  public BigInteger serialNumber() {
    return tbsCertificate.serialNumber();
  }

  public Instant notBefore() {
    return tbsCertificate.notBefore();
  }

  public Instant notAfter() {
    return tbsCertificate.notAfter();
  }

  public byte[] issuerUniqueID() {
    return tbsCertificate.issuerUniqueID();
  }

  public byte[] subjectUniqueID() {
    return tbsCertificate.subjectUniqueID();
  }

  public byte[] signature() {
    return signature.getAlignedOctets();
  }

  public Extension getExtension(Asn1Oid extensionId) {
    return tbsCertificate.getExtension(extensionId);
  }

  public boolean isValidOn(Instant time) {
    long t = time.getEpochSecond();
    return t >= notBefore().getEpochSecond() && t <= notAfter().getEpochSecond();
  }

  public void expandDetails() throws CodecException {
    tbsCertificate.expandDetails();
  }

  @Override
  public Asn1Primitive toAsn1Primitive() {
    return new Asn1Sequence(tbsCertificate, signatureAlgorithm, signature);
  }

  public boolean isSignatureValid(ContentVerifierFactory verifierFactory)
      throws SignatureException {
    if (!tbsCertificate.getSignature().equals(signatureAlgorithm)) {
      return false;
    }

    ContentVerifier verifier;
    try {
      verifier = verifierFactory.get(signatureAlgorithm);
    } catch (GenerationException e) {
      throw new SignatureException(e.getMessage(), e);
    }
    return verifier.atomicX509Verify(tbsCertificate.getEncoded(), signature.getOctets());
  }

  @Override
  public int hashCode() {
    return tbsCertificate.hashCode() * 31 * 31 +
        signatureAlgorithm.hashCode() * 31 + signature.hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof X509Certificate)) {
      return false;
    }

    X509Certificate b = (X509Certificate) obj;
    return tbsCertificate.equals(b.tbsCertificate)
        && signatureAlgorithm.equals(b.signatureAlgorithm)
        && signature.equals(b.signature);
  }

  @Override
  protected String getTitle() {
    return "Certificate";
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    tbsCertificate.toStringWithLineSep(buf, indentLevel, "tbsCertificate", true);
    signatureAlgorithm.toStringWithLineSep(buf, indentLevel, "signatureAlgorithm", true);
    return signature.toStringWithLineSep(buf, indentLevel, "Signature");
  }

}
