// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.exception.CodecException;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/**
 * Reader and writer of the TLS presentation language (RFC 8446, section 3) as used by
 * draft-ietf-plants-merkle-tree-certs.
 *
 * @author Lijun Liao (xipki)
 */
public final class MtcTls {

  private MtcTls() {
  }

  /**
   * Reader over a byte range.
   */
  public static final class Reader {

    private final byte[] buf;

    private int off;

    private final int end;

    public Reader(byte[] buf) {
      this(buf, 0, buf.length);
    }

    public Reader(byte[] buf, int off, int len) {
      this.buf = buf;
      this.off = off;
      this.end = off + len;
    }

    public boolean hasMore() {
      return off < end;
    }

    public int remaining() {
      return end - off;
    }

    public int offset() {
      return off;
    }

    private void need(int n) throws CodecException {
      if (n < 0 || end - off < n) {
        throw new CodecException("unexpected end of TLS-encoded data");
      }
    }

    public long readUint(int numBytes) throws CodecException {
      need(numBytes);
      long v = 0;
      for (int i = 0; i < numBytes; i++) {
        v = (v << 8) | (buf[off++] & 0xFF);
      }
      return v;
    }

    public int readUint8() throws CodecException {
      return (int) readUint(1);
    }

    public int readUint16() throws CodecException {
      return (int) readUint(2);
    }

    public int readUint24() throws CodecException {
      return (int) readUint(3);
    }

    public long readUint48() throws CodecException {
      return readUint(6);
    }

    /**
     * Reads an uint64. Values above 2^63-1 are returned as negative long (unsigned).
     * @return the value.
     * @throws CodecException if not enough data is available.
     */
    public long readUint64() throws CodecException {
      return readUint(8);
    }

    public byte[] readBytes(int n) throws CodecException {
      need(n);
      byte[] r = Arrays.copyOfRange(buf, off, off + n);
      off += n;
      return r;
    }

    /**
     * Reads a variable-length vector.
     * @param lenBytes number of bytes of the length prefix.
     * @param min minimal length.
     * @param max maximal length.
     * @return the content of the vector.
     * @throws CodecException if the encoding is invalid.
     */
    public byte[] readOpaque(int lenBytes, int min, int max) throws CodecException {
      int len = (int) readUint(lenBytes);
      if (len < min || len > max) {
        throw new CodecException("invalid length " + len + " of vector, expected ["
            + min + ", " + max + "]");
      }
      return readBytes(len);
    }

    /**
     * Returns a reader over a vector, and skips the vector in this reader.
     * @param lenBytes number of bytes of the length prefix.
     * @return the reader over the content of the vector.
     * @throws CodecException if the encoding is invalid.
     */
    public Reader readVector(int lenBytes) throws CodecException {
      int len = (int) readUint(lenBytes);
      need(len);
      Reader r = new Reader(buf, off, len);
      off += len;
      return r;
    }

    public void ensureEnd() throws CodecException {
      if (off != end) {
        throw new CodecException("trailing data after TLS-encoded structure");
      }
    }

  }

  /**
   * Writer.
   */
  public static final class Writer {

    private final ByteArrayOutputStream out;

    public Writer() {
      this(64);
    }

    public Writer(int initialSize) {
      this.out = new ByteArrayOutputStream(initialSize);
    }

    public Writer writeUint(long value, int numBytes) {
      if (numBytes < 8 && (value < 0 || (value >>> (8 * numBytes)) != 0)) {
        throw new IllegalArgumentException("value " + value
            + " does not fit in " + numBytes + " bytes");
      }

      for (int i = numBytes - 1; i >= 0; i--) {
        out.write((int) (value >>> (8 * i)));
      }
      return this;
    }

    public Writer writeUint8(int value) {
      return writeUint(value, 1);
    }

    public Writer writeUint16(int value) {
      return writeUint(value, 2);
    }

    public Writer writeUint24(int value) {
      return writeUint(value, 3);
    }

    public Writer writeUint48(long value) {
      return writeUint(value, 6);
    }

    public Writer writeUint64(long value) {
      return writeUint(value, 8);
    }

    public Writer writeBytes(byte[] bytes) {
      out.write(bytes, 0, bytes.length);
      return this;
    }

    public Writer writeOpaque(int lenBytes, byte[] bytes) {
      writeUint(bytes.length, lenBytes);
      return writeBytes(bytes);
    }

    public int size() {
      return out.size();
    }

    public byte[] toByteArray() {
      return out.toByteArray();
    }

  }

}
