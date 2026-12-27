// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk;

import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cert.CrlReason;

import java.math.BigInteger;
import java.time.Instant;

/**
 * Revoke Certs Request payload.
 *
 * @author Lijun Liao (xipki)
 */
public class RevokeCertsRequest extends CaIdentifierRequest {

  private final Entry[] entries;

  public RevokeCertsRequest(byte[] issuerCertSha1Fp, NameType issuer,
                            byte[] authorityKeyIdentifier, Entry[] entries) {
    super(issuerCertSha1Fp, issuer, authorityKeyIdentifier);
    this.entries = entries;
  }

  public Entry[] entries() {
    return entries;
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    int start = buf.length();
    toStringCaIdentifier(buf, indentLevel);
    appendObjects(buf, indentLevel, "entries", entries);

    return endToString(buf, indentLevel, start);
  }

  @Override
  protected void encode0(CborEncoder encoder) throws CodecException {
    super.encode0(encoder, 1);
    encoder.writeObjects(entries);
  }

  public static RevokeCertsRequest decode(byte[] encoded)
      throws CodecException {
    try (CborDecoder decoder = new ByteArrayCborDecoder(encoded)) {
      assertArrayStart("RevokeCertsRequest", decoder, 4);
      return new RevokeCertsRequest(decoder.readByteString(), NameType.decode(decoder),
          decoder.readByteString(), Entry.decodeArray(decoder));
    } catch (RuntimeException ex) {
      throw new CodecException(buildDecodeErrMessage(ex, RevokeCertsRequest.class), ex);
    }
  }

  /**
   * Entry entry.
   */
  public static class Entry extends SdkEncodable {

    /*
     * Uppercase hex encoded serialNumber.
     */
    private final BigInteger serialNumber;

    private final CrlReason reason;

    /**
     * Epoch time in seconds of invalidity time.
     */
    private final Instant invalidityTime;

    public Entry(BigInteger serialNumber, CrlReason reason) {
      this.serialNumber = serialNumber;
      this.reason = reason;
      this.invalidityTime = null;
    }

    public Entry(BigInteger serialNumber, CrlReason reason, Instant invalidityTime) {
      this.serialNumber = serialNumber;
      this.reason = reason;
      this.invalidityTime = invalidityTime;
    }

    public BigInteger serialNumber() {
      return serialNumber;
    }

    public CrlReason reason() {
      return reason;
    }

    public Instant invalidityTime() {
      return invalidityTime;
    }

    @Override
    public StringBuilder toString(StringBuilder buf, int indentLevel) {
      int start = buf.length();
      appendBigInt(buf, indentLevel, "serialNumber", serialNumber);
      appendField(buf, indentLevel, "reason", reason);
      appendField(buf, indentLevel, "invalidityTime", invalidityTime);

      return endToString(buf, indentLevel, start);
    }

    @Override
    protected void encode0(CborEncoder encoder) throws CodecException {
      encoder.writeArrayStart(3).writeBigInt(serialNumber)
          .writeEnumObj(reason).writeInstant(invalidityTime);
    }

    public static Entry decode(CborDecoder decoder) throws CodecException {
      try {
        if (decoder.readNullOrArrayLength(3)) {
          return null;
        }

        BigInteger serialNumber = decoder.readBigInt();

        String str = decoder.readTextString();
        CrlReason reason = (str == null) ? null : CrlReason.valueOf(str);

        return new Entry(serialNumber, reason, decoder.readInstant());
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
