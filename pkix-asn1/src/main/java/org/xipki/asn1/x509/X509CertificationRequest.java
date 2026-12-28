// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509;

import org.xipki.asn1.cms.AttributesGenerator;
import org.xipki.asn1.x500.DirectoryString;
import org.xipki.asn1.x500.X500Name;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.crypto.AtomicContentSigner;
import org.xipki.codec.crypto.ContentVerifier;
import org.xipki.codec.crypto.ContentVerifierFactory;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AttributeOIDs;

import java.security.SignatureException;
import java.util.List;

/**
 * PKCS10 Certification request object.
 * <pre>
 * CertificationRequest ::= SEQUENCE {
 *   certificationRequestInfo  CertificationRequestInfo,
 *   signatureAlgorithm        AlgorithmIdentifier{{ SignatureAlgorithms }},
 *   signature                 BIT STRING
 * }
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public class X509CertificationRequest extends Asn1Encodable {

public static class CsrBuilder {

  private final SubjectPublicKeyInfo publicKeyInfo;
  private final X500Name subject;
  private final AttributesGenerator attrsGenerator = new AttributesGenerator();

  public CsrBuilder(X500Name subject, SubjectPublicKeyInfo publicKeyInfo) {
    this.subject = Args.notNull(subject, "subject");
    this.publicKeyInfo = Args.notNull(publicKeyInfo, "publicKeyInfo");
  }

  public CsrBuilder setAttribute(Attribute attr) throws GenerationException {
    Asn1Oid attrType = attr.getAttrType();
    if (attrsGenerator.hasAttribute(attrType)) {
      throw new GenerationException("Attribute " + attrType + " is already set");
    }

    attrsGenerator.addAttribute(attr);
    return this;
  }

  public X509CertificationRequest build(AtomicContentSigner signer) throws SignatureException {
    X509CertificationRequestInfo info = new X509CertificationRequestInfo(subject, publicKeyInfo,
        attrsGenerator.buildSet0());
    byte[] signature = signer.atomicX509Sign(info.getEncoded());
    return new X509CertificationRequest(info, signer.x509Algorithm(), signature);
  }

}

  private final X509CertificationRequestInfo requestInfo;
  private final AlgorithmIdentifier algorithm;
  private final Asn1BitString signature;

  public X509CertificationRequest(X509CertificationRequestInfo requestInfo,
                                  AlgorithmIdentifier algorithm, Asn1BitString signature) {
    this.requestInfo = Args.notNull(requestInfo, "requestInfo");
    this.algorithm = Args.notNull(algorithm, "algorithm");
    this.signature = Args.notNull(signature, "signature");
  }

  public X509CertificationRequest(X509CertificationRequestInfo requestInfo,
                                  AlgorithmIdentifier algorithm, byte[] signature) {
    this(requestInfo, algorithm, Asn1Util.toBitString(signature));
  }

  public static X509CertificationRequest fromEncoded(byte[] encoded) throws CodecException {
    return fromAsn1(Asn1Sequence.fromEncoded(encoded));
  }

  public static X509CertificationRequest fromAsn1(Asn1Sequence seq) throws CodecException {
    Args.sequenceSizeEquals(seq, "seq", 3);
    X509CertificationRequestInfo requestInfo = X509CertificationRequestInfo.fromAsn1(seq.getSequenceAt(0));
    AlgorithmIdentifier algorithm = AlgorithmIdentifier.fromAsn1(seq.getSequenceAt(1));
    Asn1BitString signature = seq.getBitStringAt(2);
    return new X509CertificationRequest(requestInfo, algorithm, signature);
  }

  public Asn1Integer getVersion() {
    return requestInfo.getVersion();
  }

  public X500Name getSubject() {
    return requestInfo.getSubject();
  }

  public SubjectPublicKeyInfo getSubjectPKInfo() {
    return requestInfo.getSubjectPKInfo();
  }

  public Attribute.Set0 getAttributes() {
    return requestInfo.getAttributes();
  }

  public int version() {
    return requestInfo.version();
  }

  public List<Attribute> getAttributes(Asn1Oid attributeType) {
    return requestInfo.getAttributes(attributeType);
  }

  public Attribute getFirstAttribute(Asn1Oid attributeType) {
    return requestInfo.getFirstAttribute(attributeType);
  }

  public Attribute getOnlyAttribute(Asn1Oid attributeType) throws CodecException {
    return requestInfo.getOnlyAttribute(attributeType);
  }

  public X509CertificationRequestInfo getCertificationRequestInfo() {
    return requestInfo;
  }

  public AlgorithmIdentifier getSignatureAlgorithm() {
    return algorithm;
  }

  public Extensions getExtensionRequest() {
    try {
      Attribute attr = getOnlyAttribute(AttributeOIDs.pkcs9_at_extensionRequest);
      return attr == null ? null : attr.getExtensionRequest();
    } catch (CodecException e) {
      return null;
    }
  }

  public DirectoryString getChallengePassword() {
    try {
      Attribute attr = getOnlyAttribute(AttributeOIDs.pkcs9_at_challengePassword);
      return attr == null ? null : attr.getChallengePassword();
    } catch (CodecException e) {
      return null;
    }
  }

  public String challengePassword() {
    try {
      Attribute attr = getOnlyAttribute(AttributeOIDs.pkcs9_at_challengePassword);
      return attr == null ? null : attr.challengePassword();
    } catch (CodecException e) {
      return null;
    }
  }

  public Asn1BitString getSignature() {
    return signature;
  }

  public byte[] signature() {
    return signature.getAlignedOctets();
  }

  @Override
  public Asn1Primitive toAsn1Primitive() {
    return new Asn1Sequence(requestInfo, algorithm, signature);
  }

  public boolean isSignatureValid(ContentVerifierFactory verifierFactory)
      throws SignatureException {
    ContentVerifier verifier;
    try {
      verifier = verifierFactory.get(algorithm);
    } catch (GenerationException e) {
      throw new SignatureException(e.getMessage(), e);
    }
    return verifier.atomicX509Verify(requestInfo.getEncoded(), signature.getOctets());
  }

  @Override
  public int hashCode() {
    return requestInfo.hashCode() * 31 * 31 + algorithm.hashCode() * 31 + signature.hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof X509CertificationRequest)) {
      return false;
    }

    X509CertificationRequest b = (X509CertificationRequest) obj;
    return requestInfo.equals(b.requestInfo)
        && algorithm.equals(b.algorithm)
        && signature.equals(b.signature);
  }

  @Override
  protected String getTitle() {
    return "CertificationRequest";
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    requestInfo.toStringWithLineSep(buf, indentLevel, "CertificationRequest", true);
    algorithm.toStringNoLineSep(buf, indentLevel, "Algorithm", true);
    return signature.toStringNoLineSep(buf, indentLevel, "Signature");
  }

}
