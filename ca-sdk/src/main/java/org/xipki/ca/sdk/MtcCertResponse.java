// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk;

import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;

/**
 * Response with the landmark-relative Merkle Tree Certificate
 * (draft-ietf-plants-merkle-tree-certs, section 6.3), an X.509 or C509 certificate as the
 * standalone one.
 * <p>
 * If the certificate is not yet available, {@link #cert()} is {@code null} and
 * {@link #retryAfter()} is the number of seconds until the next landmark is expected.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcCertResponse extends SdkResponse {

  private final byte[] cert;

  private final int logNumber;

  private final long landmarkNumber;

  private final long retryAfter;

  public MtcCertResponse(byte[] cert, int logNumber, long landmarkNumber, long retryAfter) {
    this.cert = cert;
    this.logNumber = logNumber;
    this.landmarkNumber = landmarkNumber;
    this.retryAfter = retryAfter;
  }

  public static MtcCertResponse ofNotYetAvailable(long retryAfter) {
    return new MtcCertResponse(null, 0, 0, retryAfter);
  }

  /**
   * Returns the DER-encoded landmark-relative certificate, or {@code null} if not yet
   * available.
   * @return the certificate.
   */
  public byte[] cert() {
    return cert;
  }

  public int logNumber() {
    return logNumber;
  }

  public long landmarkNumber() {
    return landmarkNumber;
  }

  public long retryAfter() {
    return retryAfter;
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    int start = buf.length();
    appendField(buf, indentLevel, "cert", cert == null ? null : cert.length + " bytes");
    appendField(buf, indentLevel, "logNumber", logNumber);
    appendField(buf, indentLevel, "landmarkNumber", landmarkNumber);
    appendField(buf, indentLevel, "retryAfter", retryAfter);
    return endToString(buf, indentLevel, start);
  }

  @Override
  protected void encode0(CborEncoder encoder) throws CodecException {
    encoder.writeArrayStart(4).writeByteString(cert).writeInt(logNumber)
        .writeLong(landmarkNumber).writeLong(retryAfter);
  }

  public static MtcCertResponse decode(byte[] encoded) throws CodecException {
    try (CborDecoder decoder = new ByteArrayCborDecoder(encoded)) {
      assertArrayStart("MtcCertResponse", decoder, 4);
      return new MtcCertResponse(decoder.readByteString(), (int) decoder.readLong(),
          decoder.readLong(), decoder.readLong());
    } catch (RuntimeException ex) {
      throw new CodecException(buildDecodeErrMessage(ex, MtcCertResponse.class), ex);
    }
  }

}
