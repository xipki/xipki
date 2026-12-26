// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.password.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.password.PBEAlgo;
import org.xipki.util.password.PBEPasswordService;

/**
 * Tests {@link PBEPasswordService}, also with non-ASCII passwords.
 *
 * @author Lijun Liao (xipki)
 */
public class PBEPasswordServiceTest {

  @Test
  public void encryptThenDecrypt() throws Exception {
    char[] master = "master-pw".toCharArray();
    // 1, 2, 3 and 4 bytes per character in UTF-8
    for (String password : new String[] {"secret", "p\u00e4ssw\u00f6rd", "\u5bc6\u7801\u20ac",
        "a\ud83d\udd11b"}) {
      String hint = PBEPasswordService.encryptPassword(PBEAlgo.PBEWithHmacSHA256AndAES_256, 1000,
          master, password.toCharArray());
      Assert.assertEquals(password,
          new String(PBEPasswordService.decryptPassword(master, hint)));
    }
  }

}
