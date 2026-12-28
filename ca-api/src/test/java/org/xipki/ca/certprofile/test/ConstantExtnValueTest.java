// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.certprofile.xijson.conf.ConstantExtnValue;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonParser;

import java.math.BigInteger;

/**
 * Tests that {@link ConstantExtnValue} accepts the values of the profiles created before
 * version 7.
 *
 * @author Lijun Liao (xipki)
 */
public class ConstantExtnValueTest {

  @Test
  public void formerTypeAsn1() throws Exception {
    // DER: INTEGER 5
    ConstantExtnValue value = parse("ASN1", "AgEF");
    Assert.assertEquals(ConstantExtnValue.Type.RAW, value.type());
    Assert.assertEquals(BigInteger.valueOf(5), ((Asn1Integer) value.toASN1()).getValue());
  }

  @Test
  public void largeInteger() throws Exception {
    String text = "123456789012345678901234567890";
    ConstantExtnValue value = parse("INTEGER", text);
    Assert.assertEquals(new BigInteger(text), ((Asn1Integer) value.toASN1()).getValue());
    Assert.assertThrows(CodecException.class, value::toCbor);
  }

  @Test
  public void smallInteger() throws Exception {
    for (String text : new String[]{"0", "-5", Long.toString(Long.MAX_VALUE)}) {
      ConstantExtnValue value = parse("INTEGER", text);
      Assert.assertEquals(new BigInteger(text), ((Asn1Integer) value.toASN1()).getValue());
      Assert.assertNotNull(value.toCbor());
    }
  }

  private static ConstantExtnValue parse(String type, String value) throws CodecException {
    return ConstantExtnValue.parse(JsonParser.parseMap(
        "{\"type\": \"" + type + "\", \"value\": \"" + value + "\"}", false));
  }

}
