// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.c509.attr.C509Attribute;
import org.xipki.c509.attr.C509Attributes;
import org.xipki.c509.attr.C509KemPopNonce;
import org.xipki.c509.kem.C509KemChall;
import org.xipki.c509.registry.ConstAttributeType;
import org.xipki.codec.Hex;
import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.exception.CodecException;

import java.util.Arrays;

/**
 * Tests of the structures of the KEM proof-of-possession (draft-liao-ace-est-c509).
 *
 * @author Lijun Liao (xipki)
 */
public class KemStructuresTest {

  private static byte[] bytes(int len, int value) {
    byte[] b = new byte[len];
    Arrays.fill(b, (byte) value);
    return b;
  }

  @Test
  public void challengeRoundTrip() throws CodecException {
    for (Long lifetime : new Long[]{300L, null}) {
      C509KemChall c = new C509KemChall(bytes(32, 1), bytes(32, 2), bytes(65, 3),
          lifetime);
      C509KemChall parsed = C509KemChall.parse(c.getEncoded());
      Assert.assertArrayEquals(bytes(32, 1), parsed.keyId());
      Assert.assertArrayEquals(bytes(32, 2), parsed.serverId());
      Assert.assertArrayEquals(bytes(65, 3), parsed.encapsulation());
      Assert.assertEquals(lifetime, parsed.lifetime());
      Assert.assertArrayEquals(c.getEncoded(), parsed.getEncoded());
    }
  }

  @Test
  public void challengeEncoding() {
    // [h'01..', h'02..', h'0303', 300]
    String expected = "84" + "5820" + Hex.encode(bytes(32, 1)) + "5820" + Hex.encode(bytes(32, 2))
        + "420303" + "19012c";
    Assert.assertEquals(expected, Hex.encode(
        new C509KemChall(bytes(32, 1), bytes(32, 2), bytes(2, 3), 300L).getEncoded()));
  }

  @Test
  public void challengeRejectsInvalidIds() {
    String id32 = "5820" + Hex.encode(bytes(32, 1));
    String id31 = "581f" + Hex.encode(bytes(31, 1));
    for (String hex : new String[]{
        "84" + id31 + id32 + "4103f6",   // keyId of 31 bytes
        "84" + id32 + id31 + "4103f6",   // serverId of 31 bytes
        "84" + id32 + id32 + "4103" + "20", // negative lifetime
        "83" + id32 + id32 + "4103"}) {  // 3 elements
      try {
        C509KemChall.parse(Hex.decode(hex));
        Assert.fail("accepted " + hex);
      } catch (CodecException ex) {
        // expected
      }
    }
  }

  @Test
  public void nonceAttribute() throws CodecException {
    C509Attributes attrs = C509Attributes.of(
        new C509Attribute(ConstAttributeType.kemPopNonce, new C509KemPopNonce(bytes(32, 9))));
    C509Attributes parsed = C509Attributes.read(new ByteArrayCborDecoder(attrs.getEncoded()));
    Assert.assertArrayEquals(bytes(32, 9), parsed.firstValue(ConstAttributeType.kemPopNonce,
        C509KemPopNonce.class).nonce());
    Assert.assertEquals("KemPopNonce (-32768)", ConstAttributeType.describe(
        ConstAttributeType.kemPopNonce));

    // a nonce of 31 bytes
    byte[] wrong = C509Attributes.of(new C509Attribute(ConstAttributeType.kemPopNonce,
        new C509KemPopNonce(bytes(32, 9)))).getEncoded();
    // the length byte 0x20 of the nonce -> 0x1f, drop the last byte
    int i = Hex.encode(wrong).lastIndexOf("5820") / 2;
    wrong[i + 1] = 0x1f;
    try {
      C509Attributes.read(new ByteArrayCborDecoder(Arrays.copyOf(wrong, wrong.length - 1)));
      Assert.fail("nonce of 31 bytes accepted");
    } catch (CodecException ex) {
      // expected
    }
  }

}
