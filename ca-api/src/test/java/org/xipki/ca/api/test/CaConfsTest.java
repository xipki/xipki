// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.mgmt.CaConfs;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Tests the conversion of the CA configuration file and its referenced files to a ZIP file.
 *
 * @author Lijun Liao (xipki)
 */
public class CaConfsTest {

  /** The certificate file of a signer, with a short and a long (own ZIP entry) signer conf. */
  @Test
  public void certificateFileOfSigner() throws Exception {
    for (String conf : new String[] {"password=short", "password=" + "x".repeat(300)}) {
      Path dir = Files.createTempDirectory("xipki-caconfs-");
      byte[] cert = {1, 2, 3, 4};
      Files.write(dir.resolve("signer1.crt"), cert);
      Path confFile = dir.resolve("caconf.json");
      Files.writeString(confFile, "{\"signers\": [{\"name\": \"signer1\", \"type\": \"PKCS12\","
          + " \"conf\": {\"value\": \"" + conf + "\"}, \"cert\": {\"file\": \"signer1.crt\"}}]}");

      Map<String, byte[]> entries = new HashMap<>();
      try (InputStream in = CaConfs.convertFileConfToZip(confFile.toString());
           ZipInputStream zip = new ZipInputStream(in)) {
        ZipEntry entry;
        while ((entry = zip.getNextEntry()) != null) {
          entries.put(entry.getName(), zip.readAllBytes());
        }
      }

      Assert.assertArrayEquals(cert, entries.get("files/signer-signer1.crt"));
      String json = new String(entries.get("caconf.json"), StandardCharsets.UTF_8);
      Assert.assertTrue(json, json.contains("files/signer-signer1.crt"));
    }
  }

}
