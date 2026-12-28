// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk;

import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;

import java.math.BigInteger;

/**
 * Confirm Certs Request payload.
 *
 * @author Lijun Liao (xipki)
 */
public class ConfirmCertsRequest extends SdkRequest {

  private final String transactionId;

  private final Entry[] entries;

  public ConfirmCertsRequest(String transactionId, Entry[] entries) {
    this.transactionId = transactionId;
    this.entries = entries;
  }

  public String transactionId() {
    return transactionId;
  }

  public Entry[] entries() {
    return entries;
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    int start = buf.length();
    appendField(buf, indentLevel, "transactionId", transactionId);
    appendObjects(buf, indentLevel, "entries", entries);

    return endToString(buf, indentLevel, start);
  }

  @Override
  protected void encode0(CborEncoder encoder) throws CodecException {
    encoder.writeArrayStart(2).writeTextString(transactionId).writeObjects(entries);
  }

  public static ConfirmCertsRequest decode(byte[] encoded) throws CodecException {
    try (CborDecoder decoder = new ByteArrayCborDecoder(encoded)) {
      assertArrayStart("ConfirmCertsRequest", decoder, 2);
      return new ConfirmCertsRequest(decoder.readTextString(), Entry.decodeArray(decoder));
    } catch (RuntimeException ex) {
      throw new CodecException(buildDecodeErrMessage(ex, ConfirmCertsRequest.class), ex);
    }
  }

  /**
   * Entry entry.
   */
  public static class Entry extends SdkEncodable {

    private final boolean accept;

    private final BigInteger certReqId;

    /**
     * certHash.
     */
    private final byte[] certhash;

    /**
     * OID of the hash algorithm used to compute the certhash, as specified in the field
     * hashAlg of CertStatus. If null, the hash algorithm is derived from the signature
     * algorithm of the certificate.
     */
    private final String hashAlgo;

    public Entry(boolean accept, BigInteger certReqId, byte[] certhash) {
      this(accept, certReqId, certhash, null);
    }

    public Entry(boolean accept, BigInteger certReqId, byte[] certhash, String hashAlgo) {
      this.accept = accept;
      this.certhash = certhash;
      this.certReqId = certReqId;
      this.hashAlgo = hashAlgo;
    }

    public BigInteger certReqId() {
      return certReqId;
    }

    public byte[] certhash() {
      return certhash;
    }

    public String hashAlgo() {
      return hashAlgo;
    }

    public boolean isAccept() {
      return accept;
    }

    @Override
    public StringBuilder toString(StringBuilder buf, int indentLevel) {
      int start = buf.length();
      appendField(buf, indentLevel, "accept", accept);
      appendBigInt(buf, indentLevel, "certReqId", certReqId);
      appendBytes(buf, indentLevel, "certhash", certhash);
      if (hashAlgo != null) {
        appendField(buf, indentLevel, "hashAlgo", hashAlgo);
      }

      return endToString(buf, indentLevel, start);
    }

    @Override
    protected void encode0(CborEncoder encoder) throws CodecException {
      // the field hashAlgo is only encoded if present, for the compatibility with
      // older versions.
      encoder.writeArrayStart(hashAlgo == null ? 3 : 4);
      encoder.writeBoolean(accept);
      encoder.writeBigInt(certReqId);
      encoder.writeByteString(certhash);
      if (hashAlgo != null) {
        encoder.writeTextString(hashAlgo);
      }
    }

    public static Entry decode(CborDecoder decoder) throws CodecException {
      try {
        Integer arrayLen = decoder.readNullOrArrayLength();
        if (arrayLen == null) {
          return null;
        }

        if (arrayLen != 3 && arrayLen != 4) {
          throw new CodecException("invalid array length " + arrayLen + ", expected 3 or 4");
        }

        boolean accept = decoder.readBoolean();
        BigInteger certReqId = decoder.readBigInt();
        byte[] certhash = decoder.readByteString();
        String hashAlgo = (arrayLen == 4) ? decoder.readTextString() : null;
        return new Entry(accept, certReqId, certhash, hashAlgo);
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
