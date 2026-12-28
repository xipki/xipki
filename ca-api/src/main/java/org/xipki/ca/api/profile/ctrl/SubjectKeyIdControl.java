// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile.ctrl;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;

import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * GeneralName Tag.
 *
 * @author Lijun Liao (xipki)
 */
public class SubjectKeyIdControl implements JsonEncodable {

  private final SubjectKeyIdentifierMethod method;

  private final String hashAlgo;

  private final TruncateMethod truncateMethod;

  private final Integer truncateByteSize;

  public SubjectKeyIdControl() {
    this(null, null, null, null);
  }

  public SubjectKeyIdControl(
      SubjectKeyIdentifierMethod method, String hashAlgo,
      TruncateMethod truncateMethod, Integer truncateByteSize) {
    this.method = method;
    this.hashAlgo = hashAlgo;
    this.truncateMethod = truncateMethod;
    this.truncateByteSize = truncateByteSize;
  }

  public SubjectKeyIdentifierMethod getMethod() {
    return method;
  }

  public String hashAlgo() {
    return hashAlgo;
  }

  public TruncateMethod truncateMethod() {
    return truncateMethod;
  }

  public Integer truncateByteSize() {
    return truncateByteSize;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().putEnum("method", method)
        .put("hashAlgo", hashAlgo)
        .putEnum("truncateMethod", truncateMethod)
        .put("truncateByteSize", truncateByteSize);
  }

  public static SubjectKeyIdControl parse(JsonMap json)
      throws CodecException {
    return new SubjectKeyIdControl(
        json.getEnum("method", SubjectKeyIdentifierMethod.class),
        json.getString("hashAlgo"),
        json.getEnum("truncateMethod", TruncateMethod.class),
        json.getInt("truncateByteSize"));
  }

  public byte[] computeKeyIdentifier(SubjectPublicKeyInfoVariant publicKeyInfo) {
    SubjectKeyIdentifierMethod method = this.method;
    if (method == null) {
      method = SubjectKeyIdentifierMethod.METHOD1;
    }

    HashAlgo hashAlgo = null;
    if (this.hashAlgo != null) {
      try {
        hashAlgo = HashAlgo.getInstance(this.hashAlgo);
      } catch (NoSuchAlgorithmException e) {
        throw new IllegalStateException(e);
      }
    }

    TruncateMethod truncateMethod = this.truncateMethod;
    if (truncateByteSize != null) {
      if (truncateMethod == null) {
        truncateMethod = TruncateMethod.LEFT;
      }
    }

    byte[] hashValue = hashAlgo == null
        ? publicKeyInfo.computeDefaultSubjectKeyIdentifier()
        : publicKeyInfo.computeSubjectKeyIdentifier(hashAlgo);
    int hLen = hashValue.length;

    if (method == SubjectKeyIdentifierMethod.METHOD2) {
      byte[] id = Arrays.copyOfRange(hashValue, hLen - 8, hLen);
      id[0] = (byte) ((0x0F & id[0]) | 0x40);
      return id;
    } else { // use METHOD_1
      if (truncateByteSize == null || (truncateByteSize >= hLen)) {
        return hashValue;
      }

      if (truncateMethod == TruncateMethod.LEFT) {
        return Arrays.copyOfRange(hashValue, 0, truncateByteSize);
      } else {
        return Arrays.copyOfRange(hashValue, hLen - truncateByteSize, hLen);
      }
    }
  }

  /**
   * Subject Key Identifier Method enumeration.
   */
  public enum SubjectKeyIdentifierMethod {
    METHOD1,
    METHOD2
  }

  /**
   * Truncate Method enumeration.
   */
  public enum TruncateMethod {
    LEFT,
    RIGHT
  }

}
