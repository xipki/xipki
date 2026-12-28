// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.server.CertprofileFactoryRegister;
import org.xipki.ca.server.FileCaConfStore;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.crypto.core.CertFormat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Tests the merge of the element {@code dbSchemas} of several CA configuration files.
 *
 * @author Lijun Liao (xipki)
 */
public class FileCaConfStoreTest {

  @Test
  public void dbSchemasOfAllFiles() throws Exception {
    FileCaConfStore store = store("\"VENDOR\": \"XIPKI\"",
        "\"VENDOR\": \"XIPKI\", \"X500NAME_MAXLEN\": \"100\", \"CERTFORMAT\": \"C509\"");
    Map<String, String> dbSchemas = store.getDbSchemas();
    Assert.assertEquals("XIPKI", dbSchemas.get("VENDOR"));
    Assert.assertEquals("100", dbSchemas.get("X500NAME_MAXLEN"));
    Assert.assertEquals(CertFormat.C509, store.getCertFormat());
  }

  @Test
  public void differentValues() {
    Assert.assertThrows(InvalidConfException.class,
        () -> store("\"X500NAME_MAXLEN\": \"100\"", "\"X500NAME_MAXLEN\": \"200\""));
    // also if the first file does not contain the entry
    Assert.assertThrows(InvalidConfException.class,
        () -> store("", "\"X500NAME_MAXLEN\": \"100\"", "\"X500NAME_MAXLEN\": \"200\""));
  }

  private static FileCaConfStore store(String... dbSchemas) throws Exception {
    Path dir = Files.createTempDirectory("xipki-file-caconf-");
    String[] files = new String[dbSchemas.length];
    for (int i = 0; i < files.length; i++) {
      Path file = dir.resolve("caconf" + i + ".json");
      Files.writeString(file, "{\"dbSchemas\": {" + dbSchemas[i] + "}}");
      files[i] = file.toString();
    }
    return new FileCaConfStore(null, new CertprofileFactoryRegister(), List.of(files), null);
  }

}
