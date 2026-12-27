// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.misc.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.misc.BatchReplace;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;

/**
 * Tests {@link BatchReplace}, the tool used by the setup scripts (prepare.sh, demo.sh) to replace
 * placeholders in the configuration files.
 *
 * @author Lijun Liao (xipki)
 */
public class BatchReplaceTest {

  @Test
  public void replacePlaceholders() throws Exception {
    Path dir = Files.createTempDirectory("xipki-batch-replace-");
    Path etc = Files.createDirectories(dir.resolve("etc"));
    Path sub = Files.createDirectories(etc.resolve("sub"));
    Path skipped = Files.createDirectories(etc.resolve("skipped"));

    write(etc.resolve("a.json"), "{\"host\": \"@HOST@\", \"port\": @PORT@}\nkeep @OTHER@\n");
    write(sub.resolve("b.properties"), "url=https://@HOST@:@PORT@/ca\n");
    // not included suffix
    write(etc.resolve("c.txt"), "@HOST@\n");
    // excluded directory and file
    write(skipped.resolve("d.json"), "@HOST@\n");
    write(etc.resolve("excluded.json"), "@HOST@\n");
    // included, but without placeholder: not rewritten
    Path unchanged = write(etc.resolve("e.json"), "no placeholder\n");
    FileTime oldTime = FileTime.fromMillis(1_000_000_000L);
    Files.setLastModifiedTime(unchanged, oldTime);

    System.setProperty("xipki.test.port", "8443");
    try {
      Path conf = dir.resolve("conf.json");
      Files.writeString(conf, "{\n"
          + "  \"prefix\": \"@\", \"suffix\": \"@\",\n"
          + "  \"sections\": [\n"
          + "    {\"description\": \"main\",\n"
          + "     \"includes\": {\"dirs\": [\"etc\"], \"suffixes\": [\".json\", \".properties\"]},\n"
          + "     \"excludes\": {\"dirs\": [\"etc/skipped\"], \"files\": [\"etc/excluded.json\"]},\n"
          + "     \"replacements\": {\"HOST\": \"ca.example.com\","
          + " \"PORT\": \"${sys:xipki.test.port}\"}},\n"
          + "    {\"description\": \"without includes\", \"replacements\": {\"OTHER\": \"x\"}}\n"
          + "  ]\n"
          + "}\n");
      BatchReplace.main(new String[]{conf.toString()});
    } finally {
      System.clearProperty("xipki.test.port");
    }

    Assert.assertEquals("{\"host\": \"ca.example.com\", \"port\": 8443}\nkeep @OTHER@\n",
        Files.readString(etc.resolve("a.json")));
    Assert.assertEquals("url=https://ca.example.com:8443/ca\n",
        Files.readString(sub.resolve("b.properties")));
    Assert.assertEquals("@HOST@\n", Files.readString(etc.resolve("c.txt")));
    Assert.assertEquals("@HOST@\n", Files.readString(skipped.resolve("d.json")));
    Assert.assertEquals("@HOST@\n", Files.readString(etc.resolve("excluded.json")));
    Assert.assertEquals("no placeholder\n", Files.readString(unchanged));
    Assert.assertEquals("unchanged file is not rewritten", oldTime,
        Files.getLastModifiedTime(unchanged));
  }

  @Test
  public void basedirRelativeToConfFile() throws Exception {
    Path dir = Files.createTempDirectory("xipki-batch-replace-");
    Path setup = Files.createDirectories(dir.resolve("setup"));
    Path etc = Files.createDirectories(dir.resolve("xipki/etc"));
    write(etc.resolve("a.json"), "[X]\n");

    Path conf = setup.resolve("conf.json");
    // basedir relative to the directory of conf.json; without prefix and suffix
    Files.writeString(conf, "{\"basedir\": \"../xipki\", \"sections\": [{\"description\": \"s\","
        + " \"includes\": {\"dirs\": [\"etc\"], \"suffixes\": [\".json\"]},"
        + " \"replacements\": {\"[X]\": \"value\"}}]}");
    BatchReplace.main(new String[]{conf.toString()});
    Assert.assertEquals("value\n", Files.readString(etc.resolve("a.json")));
  }

  private static Path write(Path file, String content) throws Exception {
    Files.writeString(file, content);
    return file;
  }

}
