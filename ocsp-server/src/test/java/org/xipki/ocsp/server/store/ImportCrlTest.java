// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509NameVariant;
import org.xipki.codec.Hex;

/**
 * Test of the revocation time and the names computed by {@link ImportCrl}.
 *
 * @author Lijun Liao (xipki)
 */
public class ImportCrlTest {

  private static final long BASE = 1_700_000_000L;

  @Test
  public void revocationTime() throws Exception {
    assertOffset(0, "00");
    assertOffset(0xff, "ff");
    assertOffset(0x010203, "010203");
    assertOffset(0x7fffffffL, "7fffffff");
    // unsigned: above the range of int
    assertOffset(0x80000000L, "80000000");
    assertOffset(0xffffffffL, "ffffffff");
    assertOffset(0x0100000002L, "0100000002");
    assertOffset(1, "0000000000000001");
  }

  @Test
  public void revocationTimeOutOfRange() {
    for (String date : new String[]{
        "8000000000000000", "ffffffffffffffff", "7fffffffffffffff"}) {
      Assert.assertThrows(date, ImportCrl.ImportCrlException.class,
          () -> ImportCrl.revocationTime(BASE, Hex.decode(date)));
    }
  }

  /** A C509 CRL may name an X.509 CA, which is not supported by the import. */
  @Test
  public void nameOfOtherType() throws Exception {
    C509Name name = new C509Name("CN=myca");
    Assert.assertEquals(name, ImportCrl.c509Name(C509NameVariant.ofC509(name), "authority"));

    C509NameVariant x509Name = C509NameVariant.ofX509(new X500Name("CN=myca").getEncoded());
    ImportCrl.ImportCrlException ex = Assert.assertThrows(ImportCrl.ImportCrlException.class,
        () -> ImportCrl.c509Name(x509Name, "authority"));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("the authority is not a C509"));
  }

  private static void assertOffset(long expected, String date) throws Exception {
    Assert.assertEquals(date, BASE + expected,
        ImportCrl.revocationTime(BASE, Hex.decode(date)));
  }

}
