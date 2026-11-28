// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.cmp.PKIBody;
import org.xipki.asn1.cmp.PKIMessage;
import org.xipki.codec.exception.CodecException;

import java.io.ByteArrayOutputStream;

/**
 * Tests that the deeply nested CMP messages are rejected with {@link CodecException}, instead of
 * causing the {@link StackOverflowError} (the same class of vulnerability as the Bouncy Castle
 * CVE-2026-13506).
 *
 * @author Lijun Liao (xipki)
 */
public class CmpNestedMessageTest {

  private static byte[] tlv(int tag, byte[] value) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(tag);
    int n = value.length;
    if (n < 0x80) {
      out.write(n);
    } else if (n < 0x100) {
      out.write(0x81);
      out.write(n);
    } else if (n < 0x10000) {
      out.write(0x82);
      out.write(n >> 8);
      out.write(n);
    } else {
      out.write(0x83);
      out.write(n >> 16);
      out.write(n >> 8);
      out.write(n);
    }
    out.writeBytes(value);
    return out.toByteArray();
  }

  private static byte[] concat(byte[]... arrays) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (byte[] a : arrays) {
      out.writeBytes(a);
    }
    return out.toByteArray();
  }

  /**
   * PKIMessage { header, nested [20] { PKIMessage { header, nested [20] { ... pkiconf } } } }.
   */
  private static byte[] nestedMessage(int levels) {
    // GeneralName: directoryName [4] EXPLICIT Name (empty)
    byte[] generalName = tlv(0xA4, tlv(0x30, new byte[0]));
    // PKIHeader { pvno 2, sender, recipient }
    byte[] header = tlv(0x30, concat(new byte[] {2, 1, 2}, generalName, generalName));
    // pkiconf [19] NULL
    byte[] msg = tlv(0x30, concat(header, tlv(0xB3, new byte[] {5, 0})));
    for (int i = 0; i < levels; i++) {
      // nested [20] PKIMessages
      msg = tlv(0x30, concat(header, tlv(0xB4, tlv(0x30, msg))));
    }
    return msg;
  }

  private static int nestedLevels(PKIMessage msg) {
    int levels = 0;
    while (msg.getBody().getTagNo() == PKIBody.tag_nested) {
      msg = msg.getBody().getNested().get(0);
      levels++;
    }
    return levels;
  }

  @Test
  public void nestedWithinLimit() throws CodecException {
    for (int levels = 0; levels <= PKIBody.MAX_NESTED_LEVEL; levels++) {
      PKIMessage msg = PKIMessage.fromEncoded(nestedMessage(levels));
      Assert.assertEquals(levels, nestedLevels(msg));
    }
  }

  @Test
  public void nestedBeyondLimit() {
    CodecException ex = Assert.assertThrows(CodecException.class,
        () -> PKIMessage.fromEncoded(nestedMessage(PKIBody.MAX_NESTED_LEVEL + 1)));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("nested messages"));
  }

  @Test
  public void deeplyNestedRejected() {
    // caused StackOverflowError before
    Assert.assertThrows(CodecException.class,
        () -> PKIMessage.fromEncoded(nestedMessage(20000)));
  }

}
