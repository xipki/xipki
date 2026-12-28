// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.certprofile.xijson.conf.GeneralNameType;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonParser;
import org.xipki.pkix.cert.id.GeneralNameTag;

import java.util.Set;

/**
 * Tests that {@link GeneralNameType} keeps the restriction {@code otherNameTypes} of the profiles
 * created before version 7.
 *
 * @author Lijun Liao (xipki)
 */
public class GeneralNameTypeTest {

  @Test
  public void otherNameTypesReplaceModeOtherName() throws Exception {
    GeneralNameType type = parse("{\"modes\": [\"DNSName\", \"otherName\"], \"otherNameTypes\":"
        + " [\"MACAddress\", \"SmtpUTF8Mailbox\", \"HardwareModuleName\", \"1.2.3.4.5\"]}");
    Set<GeneralNameTag> expected = Set.of(GeneralNameTag.DNSName, GeneralNameTag.MACAddress,
        GeneralNameTag.smtpUTF8Mailbox, GeneralNameTag.hardwareModuleName,
        GeneralNameTag.ofOid(new Asn1Oid("1.2.3.4.5")));
    Assert.assertEquals(expected, type.modes());
    Assert.assertEquals("after encoding", expected,
        GeneralNameType.parse(type.toCodec()).modes());
  }

  @Test
  public void otherNameWithoutTypesIsNotRestricted() throws Exception {
    Assert.assertEquals(Set.of(GeneralNameTag.otherName),
        parse("{\"modes\": [\"otherName\"]}").modes());
  }

  @Test
  public void otherNameTypesWithoutModeOtherName() throws Exception {
    Assert.assertEquals(Set.of(GeneralNameTag.DNSName),
        parse("{\"modes\": [\"DNSName\"], \"otherNameTypes\": [\"MACAddress\"]}").modes());
  }

  @Test
  public void invalidOtherNameTypes() {
    Assert.assertThrows(CodecException.class,
        () -> parse("{\"modes\": [\"otherName\"], \"otherNameTypes\": [\"unknown\"]}"));
    Assert.assertThrows(CodecException.class,
        () -> parse("{\"modes\": [\"otherName\"], \"otherNameTypes\": [\"7\"]}"));
  }

  private static GeneralNameType parse(String json) throws CodecException {
    return GeneralNameType.parse(JsonParser.parseMap(json, false));
  }

}
