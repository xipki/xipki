// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * <pre>
 * enum { (2^16-1) } MTCLogEntryExtensionType;
 * struct {
 *     MTCLogEntryExtensionType extension_type;
 *     opaque extension_data&lt;0..2^16-1&gt;;
 * } MTCLogEntryExtension;
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public final class MtcLogEntryExtension {

  private final int type;

  private final byte[] data;

  public MtcLogEntryExtension(int type, byte[] data) {
    this.type = Args.range(type, "type", 0, 0xFFFF);
    this.data = Args.notNull(data, "data").clone();
    if (data.length > 0xFFFF) {
      throw new IllegalArgumentException("data too long");
    }
  }

  public int type() {
    return type;
  }

  public byte[] data() {
    return data.clone();
  }

  /**
   * Encodes the vector {@code MTCLogEntryExtension extensions<0..2^16-1>}.
   * @param w the writer.
   * @param extensions the extensions, may be null.
   */
  static void writeList(MtcTls.Writer w, List<MtcLogEntryExtension> extensions) {
    MtcTls.Writer inner = new MtcTls.Writer();
    if (extensions != null) {
      int prevType = -1;
      for (MtcLogEntryExtension ext : extensions) {
        if (ext.type <= prevType) {
          throw new IllegalArgumentException(
              "extensions are not sorted by extension_type or contain duplicates");
        }
        prevType = ext.type;
        inner.writeUint16(ext.type).writeOpaque(2, ext.data);
      }
    }
    w.writeOpaque(2, inner.toByteArray());
  }

  static List<MtcLogEntryExtension> readList(MtcTls.Reader r) throws CodecException {
    MtcTls.Reader inner = r.readVector(2);
    if (!inner.hasMore()) {
      return Collections.emptyList();
    }

    List<MtcLogEntryExtension> list = new ArrayList<>(2);
    int prevType = -1;
    while (inner.hasMore()) {
      int type = inner.readUint16();
      if (type <= prevType) {
        throw new CodecException(
            "extensions are not sorted by extension_type or contain duplicates");
      }
      prevType = type;
      list.add(new MtcLogEntryExtension(type, inner.readOpaque(2, 0, 0xFFFF)));
    }
    return Collections.unmodifiableList(list);
  }

  @Override
  public boolean equals(Object obj) {
    if (!(obj instanceof MtcLogEntryExtension)) {
      return false;
    }
    MtcLogEntryExtension b = (MtcLogEntryExtension) obj;
    return type == b.type && Arrays.equals(data, b.data);
  }

  @Override
  public int hashCode() {
    return type * 31 + Arrays.hashCode(data);
  }

}
