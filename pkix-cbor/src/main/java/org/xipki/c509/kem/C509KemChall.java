// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.kem;

import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.base.C509CborItem;
import org.xipki.c509.base.C509TextTree;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

/**
 * The KEM challenge of draft-liao-ace-est-c509, the response to /kemc.
 * <pre>
 * C509KemChall = [
 *   keyId: bstr .size 32,
 *   serverId: bstr .size 32,
 *   encapsulation: bstr,
 *   lifetime: uint / null,
 * ]
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public final class C509KemChall extends C509CborItem {

  /** Length of keyId and serverId. */
  public static final int ID_LENGTH = 32;

  private final byte[] keyId;

  private final byte[] serverId;

  private final byte[] encapsulation;

  private final Long lifetime;

  /**
   * @param lifetime the lifetime in seconds, or null if it is not communicated.
   */
  public C509KemChall(byte[] keyId, byte[] serverId, byte[] encapsulation, Long lifetime) {
    this.keyId = checkId(Args.notNull(keyId, "keyId"), "keyId");
    this.serverId = checkId(Args.notNull(serverId, "serverId"), "serverId");
    this.encapsulation = Args.notNull(encapsulation, "encapsulation").clone();
    if (lifetime != null && lifetime < 0) {
      throw new IllegalArgumentException("negative lifetime " + lifetime);
    }
    this.lifetime = lifetime;
  }

  private static byte[] checkId(byte[] id, String name) {
    if (id.length != ID_LENGTH) {
      throw new IllegalArgumentException(name + " must be " + ID_LENGTH + " bytes: " + id.length);
    }
    return id.clone();
  }

  public byte[] keyId() {
    return keyId.clone();
  }

  public byte[] serverId() {
    return serverId.clone();
  }

  public byte[] encapsulation() {
    return encapsulation.clone();
  }

  /** The lifetime in seconds, or null. */
  public Long lifetime() {
    return lifetime;
  }

  public static C509KemChall read(CborDecoder in) throws CodecException {
    in.readArrayLength(4);
    byte[] keyId = readId(in, "keyId");
    byte[] serverId = readId(in, "serverId");
    byte[] encapsulation = in.readByteString();
    if (encapsulation == null) {
      throw new CodecException("encapsulation must not be null");
    }
    Long lifetime = null;
    if (!in.peekType().isNullThenRead(in)) {
      lifetime = in.readLong();
      if (lifetime < 0) {
        throw new CodecException("negative lifetime " + lifetime);
      }
    }
    return new C509KemChall(keyId, serverId, encapsulation, lifetime);
  }

  private static byte[] readId(CborDecoder in, String name) throws CodecException {
    byte[] id = in.readByteString();
    if (id == null || id.length != ID_LENGTH) {
      throw new CodecException(name + " must be " + ID_LENGTH + " bytes");
    }
    return id;
  }

  public static C509KemChall parse(byte[] encoded) throws CodecException {
    return C509Cbor.parse(encoded, C509KemChall::read);
  }

  @Override
  protected void writeTo(CborEncoder out) throws CodecException {
    out.writeArrayStart(4);
    out.writeByteString(keyId);
    out.writeByteString(serverId);
    out.writeByteString(encapsulation);
    if (lifetime == null) {
      out.writeNull();
    } else {
      out.writeLong(lifetime);
    }
  }

  @Override
  protected void render(C509TextTree out) {
    out.hex("key ID", keyId)
        .hex("server ID", serverId)
        .hex("encapsulation", encapsulation)
        .kv("lifetime", lifetime == null ? "not communicated" : lifetime + " s");
  }

  @Override
  protected String getTitle() {
    return "KEM Challenge";
  }

}
