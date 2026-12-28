// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk;

import org.xipki.asn1.x509.Extensions;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

import java.math.BigInteger;
import java.time.Instant;

/**
 * Enroll Certs Request payload.
 *
 * @author Lijun Liao (xipki)
 */
public class EnrollCertsRequest extends SdkRequest {

  private String transactionId;

  /**
   * For case to enroll more than 1 certificates in one request, default to
   * false.
   * <ul>
   *   <li>true: either all certificates have been enrolled or failed.</li>
   *   <li>false: each certificate may have been enrolled or failed</li>
   * </ul>
   */
  private Boolean groupEnroll;

  /**
   * Whether an explicit confirm is required. Default to false.
   */
  private Boolean explicitConfirm;

  private Integer confirmWaitTimeMs;

  /**
   * Specifies how to embed the CA certificate in the response:
   */
  private EmbedCertsMode caCertMode;

  private Entry[] entries;

  public String transactionId() {
    return transactionId;
  }

  public void setTransactionId(String transactionId) {
    this.transactionId = transactionId;
  }

  public Boolean groupEnroll() {
    return groupEnroll;
  }

  public void setGroupEnroll(Boolean groupEnroll) {
    this.groupEnroll = groupEnroll;
  }

  public Boolean explicitConfirm() {
    return explicitConfirm;
  }

  public void setExplicitConfirm(Boolean explicitConfirm) {
    this.explicitConfirm = explicitConfirm;
  }

  public Integer confirmWaitTimeMs() {
    return confirmWaitTimeMs;
  }

  public void setConfirmWaitTimeMs(Integer confirmWaitTimeMs) {
    this.confirmWaitTimeMs = confirmWaitTimeMs;
  }

  public EmbedCertsMode caCertMode() {
    return caCertMode;
  }

  public void setCaCertMode(EmbedCertsMode caCertMode) {
    this.caCertMode = caCertMode;
  }

  public Entry[] entries() {
    return entries;
  }

  public void setEntries(Entry[] entries) {
    this.entries = entries;
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    int start = buf.length();
    appendField(buf, indentLevel, "transactionId", transactionId);
    appendField(buf, indentLevel, "groupEnroll", groupEnroll);
    appendField(buf, indentLevel, "explicitConfirm", explicitConfirm);
    appendField(buf, indentLevel, "confirmWaitTimeMs", confirmWaitTimeMs);
    appendField(buf, indentLevel, "caCertMode", caCertMode);
    appendObjects(buf, indentLevel, "entries", entries);

    return endToString(buf, indentLevel, start);
  }

  @Override
  protected void encode0(CborEncoder encoder) throws CodecException {
    encoder.writeArrayStart(6).writeTextString(transactionId)
        .writeBooleanObj(groupEnroll).writeBooleanObj(explicitConfirm)
        .writeIntObj(confirmWaitTimeMs).writeEnumObj(caCertMode).writeObjects(entries);
  }

  public static EnrollCertsRequest decode(byte[] encoded) throws CodecException {
    try (CborDecoder decoder = new ByteArrayCborDecoder(encoded)) {
      assertArrayStart("EnrollCertsRequest", decoder, 6);
      EnrollCertsRequest ret = new EnrollCertsRequest();
      ret.setTransactionId(decoder.readTextString());
      ret.setGroupEnroll(decoder.readBooleanObj());
      ret.setExplicitConfirm(decoder.readBooleanObj());
      ret.setConfirmWaitTimeMs(decoder.readIntObj());
      String str = decoder.readTextString();
      if (str != null) {
        ret.setCaCertMode(EmbedCertsMode.valueOf(str));
      }
      ret.setEntries(Entry.decodeArray(decoder));
      return ret;
    } catch (RuntimeException ex) {
      throw new CodecException(buildDecodeErrMessage(ex, EnrollCertsRequest.class), ex);
    }
  }

  /**
   * Entry entry.
   */
  public static class Entry extends SdkEncodable {

    private BigInteger certReqId;

    private String certprofile;

    /**
     * Specifies the PKCS#10 Request. Note that the CA does NOT verify the
     * signature of this request. You may also put any dummy value in the
     * signature field. The verification of CSR must be processed by the CA
     * client calling the enrolment service.
     * <p>
     * If p10req is set, the {@link #subject}, {@link #subjectPublicKey} and
     * {@link #extensions} will be ignored.
     */
    private byte[] p10req;

    /**
     * Specifies the Subject. If not for re-enroll, subject must be set if
     * p10req is not present, set it to empty string if empty subject is
     * expected. Must be set if p10req is not present.
     */
    private NameType subject;

    /**
     * Specifies the DER-encoded SubjectPublicKeyInfo (X509) or CBOr-encoded
     * C509SubjectPublicKeyInfo.
     * If both this and the p10req is not set, CA will generate the keypair.
     */
    private byte[] subjectPublicKey;

    /**
     * Specifies the additional extensions. Will be considered only if p10req
     * is not present.
     */
    private byte[] extensions;

    /**
     * Epoch time in seconds of not-before.
     */
    private Instant notBefore;

    /**
     * Epoch time in seconds of not-after.
     */
    private Instant notAfter;

    private OldCertInfo oldCertInfo;

    /**
     * Specifies the C509 public key algorithm of the keypair to be generated by the CA. If not
     * set, it is chosen by the CA. Will be considered only if the CA generates the keypair.
     */
    private Integer keypairAlgorithm;

    public BigInteger certReqId() {
      return certReqId;
    }

    public void setCertReqId(BigInteger certReqId) {
      this.certReqId = certReqId;
    }

    public String certprofile() {
      return certprofile;
    }

    public void setCertprofile(String certprofile) {
      this.certprofile = certprofile;
    }

    public byte[] subjectPublicKey() {
      return subjectPublicKey;
    }

    public void setSubjectPublicKey(byte[] subjectPublicKey) {
      this.subjectPublicKey = subjectPublicKey;
    }

    public void subjectPublicKey(SubjectPublicKeyInfo subjectPublicKey) {
      this.subjectPublicKey = subjectPublicKey == null ? null : subjectPublicKey.getEncoded();
    }

    public void subjectPublicKey(C509SubjectPublicKeyInfo subjectPublicKey) {
      this.subjectPublicKey = subjectPublicKey == null ? null : subjectPublicKey.getEncoded();
    }

    public NameType subject() {
      return subject;
    }

    public void setSubject(NameType subject) {
      this.subject = subject;
    }

    public byte[] extensions() {
      return extensions;
    }

    public void setExtensions(byte[] extensions) {
      this.extensions = extensions;
    }

    public void extensions(Extensions extensions) {
      this.extensions = extensions == null ? null : extensions.getEncoded();
    }

    public void extensions(C509Extensions extensions) {
      this.extensions = extensions == null ? null : extensions.getEncoded();
    }

    public byte[] p10req() {
      return p10req;
    }

    public void setP10req(byte[] p10req) {
      this.p10req = p10req;
    }

    public Instant notBefore() {
      return notBefore;
    }

    public void setNotBefore(Instant notBefore) {
      this.notBefore = notBefore;
    }

    public Instant notAfter() {
      return notAfter;
    }

    public void setNotAfter(Instant notAfter) {
      this.notAfter = notAfter;
    }

    public OldCertInfo oldCertInfo() {
      return oldCertInfo;
    }

    public void setOldCertInfo(OldCertInfo oldCertInfo) {
      this.oldCertInfo = oldCertInfo;
    }

    public Integer keypairAlgorithm() {
      return keypairAlgorithm;
    }

    public void setKeypairAlgorithm(Integer keypairAlgorithm) {
      this.keypairAlgorithm = keypairAlgorithm;
    }

    @Override
    public StringBuilder toString(StringBuilder buf, int indentLevel) {
      int start = buf.length();
      appendBigInt(buf, indentLevel, "certReqId", certReqId);
      appendField(buf, indentLevel, "certprofile", certprofile);
      appendLongBytes(buf, indentLevel, "p10req", p10req);
      appendName(buf, indentLevel, "subject", subject);
      appendLongBytes(buf, indentLevel, "subjectPublicKey", subjectPublicKey);
      appendLongBytes(buf, indentLevel, "extensions", extensions);
      appendField(buf, indentLevel, "notBefore", notBefore);
      appendField(buf, indentLevel, "notAfter", notAfter);
      appendObject(buf, indentLevel, "oldCertInfo", oldCertInfo);
      appendField(buf, indentLevel, "keypairAlgorithm", keypairAlgorithm);

      return endToString(buf, indentLevel, start);
    }

    @Override
    protected void encode0(CborEncoder encoder) throws CodecException {
      encoder.writeArrayStart(10);
      encoder.writeBigInt(certReqId);
      encoder.writeTextString(certprofile);
      encoder.writeByteString(p10req);
      encoder.writeObject(subject);
      encoder.writeByteString(subjectPublicKey);
      encoder.writeByteString(extensions);
      encoder.writeInstant(notBefore);
      encoder.writeInstant(notAfter);
      encoder.writeObject(oldCertInfo);
      encoder.writeIntObj(keypairAlgorithm);
    }

    public static Entry decode(CborDecoder decoder) throws CodecException {
      try {
        if (decoder.readNullOrArrayLength(10)) {
          return null;
        }

        Entry ret = new Entry();
        ret.setCertReqId(decoder.readBigInt());
        ret.setCertprofile(decoder.readTextString());
        ret.setP10req(decoder.readByteString());
        ret.setSubject(NameType.decode(decoder));
        ret.setSubjectPublicKey(decoder.readByteString());
        ret.setExtensions(decoder.readByteString());
        ret.setNotBefore(decoder.readInstant());
        ret.setNotAfter(decoder.readInstant());
        ret.setOldCertInfo(OldCertInfo.decode(decoder));
        ret.setKeypairAlgorithm(decoder.readIntObj());
        return ret;
      } catch (RuntimeException ex) {
        throw new CodecException(buildDecodeErrMessage(ex, Entry.class), ex);
      }
    }

    public static Entry[] decodeArray(CborDecoder decoder) throws CodecException {
      Integer arrayLen = decoder.readNullOrArrayLength();
      if (arrayLen == null) {
        return null;
      }

      Entry[] entries = new Entry[arrayLen];
      for (int i = 0; i < arrayLen; i++) {
        entries[i] = Entry.decode(decoder);
      }

      return entries;
    }

  }
}
