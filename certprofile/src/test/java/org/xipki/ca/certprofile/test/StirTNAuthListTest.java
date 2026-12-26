// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.util.extra.exception.CertprofileException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * The extension STIR-TNAuthList, whose value is always taken from the request.
 *
 * @author Lijun Liao (xipki)
 */
public class StirTNAuthListTest {

  private static final Path PROFILE = Paths.get("../assemblies/xipki-qa/src/assembly/unfiltered/"
      + "xipki-qa-cli/qa/certprofile/certprofile-stir.json");

  @Test
  public void inRequest() throws Exception {
    init("required");
    init("optional");
    // without value
    Assert.assertThrows(CertprofileException.class, () -> init("forbidden"));
  }

  private static void init(String inRequest) throws Exception {
    String conf = Files.readString(PROFILE);
    // the last extension of the profile
    int start = conf.indexOf("\"STIR-TNAuthList\"");
    Assert.assertTrue("STIR-TNAuthList", start > 0);
    String extension = conf.substring(start);
    String changed = extension.replaceFirst("(\"inRequest\"\\s*:\\s*)\"required\"",
        "$1\"" + inRequest + "\"");
    Assert.assertTrue(changed, changed.contains("\"" + inRequest + "\""));
    new XijsonCertprofile().initialize(conf.substring(0, start) + changed);
  }

}
