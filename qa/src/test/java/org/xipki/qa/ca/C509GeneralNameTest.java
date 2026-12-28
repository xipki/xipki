// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.c509.base.C509ObjectId;
import org.xipki.c509.base.C509OtherName;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.GeneralNameVariant;
import org.xipki.pkix.cert.id.GeneralNameTag;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * The C509 otherName types permitted by OID, in the CA ({@link ProfileUtil}).
 *
 * @author Lijun Liao (xipki)
 */
public class C509GeneralNameTest {

  private static final Path QA_DIR = Paths.get(
      "../assemblies/xipki-qa/src/assembly/unfiltered/c509/xipki-qa-cli/qa");

  private static final GeneralNameTag OID_TAG = GeneralNameTag.ofOid(new Asn1Oid("1.2.3.4.5"));

  @Test
  public void shippedProfile() throws Exception {
    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(CertFormat.C509, Files.readString(
        QA_DIR.resolve("certprofile/certprofile-othernames.json")));
    Assert.assertTrue(profile.subjectAltNameModes().contains(OID_TAG));

    C509AltName san = C509Extensions.parse(
            Files.readAllBytes(QA_DIR.resolve("extensions/othernames.cbor")))
        .get(ConstExtensionId.subjectAltName).value(C509AltName.class);
    Assert.assertEquals(4, san.names().size());
    for (C509GeneralName name : san.names().asList()) {
      assertPermitted(name, profile.subjectAltNameModes());
    }
  }

  @Test
  public void otherNameByOid() throws Exception {
    byte[] value = {0x05, 0x00};
    C509GeneralName permitted = C509GeneralName.otherName(
        new C509OtherName(C509ObjectId.of("1.2.3.4.5"), value));
    C509GeneralName forbidden = C509GeneralName.otherName(
        new C509OtherName(C509ObjectId.of("1.2.3.4.6"), value));
    C509GeneralName mailbox = C509GeneralName.smtpUtf8Mailbox("a@example.org");

    // the OID first
    Set<GeneralNameTag> modes = new LinkedHashSet<>(
        List.of(OID_TAG, GeneralNameTag.smtpUTF8Mailbox));
    assertPermitted(permitted, modes);
    assertPermitted(mailbox, modes);

    Assert.assertThrows(BadCertTemplateException.class,
        () -> ProfileUtil.createGeneralName(GeneralNameVariant.ofC509(forbidden), modes));

    // otherName: all types
    assertPermitted(forbidden, Set.of(GeneralNameTag.otherName));

    // not restricted
    Assert.assertEquals(forbidden, ProfileUtil.createGeneralName(
        GeneralNameVariant.ofC509(forbidden), null).c509());
  }

  private static void assertPermitted(C509GeneralName name, Set<GeneralNameTag> modes)
      throws Exception {
    Assert.assertEquals(name, ProfileUtil.createGeneralName(
        GeneralNameVariant.ofC509(name), modes).c509());
  }

}
