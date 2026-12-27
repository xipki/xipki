// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.conf.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.util.conf.FileOrValue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

/**
 * Tests {@link FileOrValue}: inline values and files (relative to a base directory), the JSON
 * form, and that the value is not printed completely.
 *
 * @author Lijun Liao (xipki)
 */
public class FileOrValueTest {

  @Test
  public void inlineValue() throws Exception {
    FileOrValue v = FileOrValue.ofValue("inline content");
    Assert.assertEquals("inline content", v.readContent());
    Assert.assertEquals("inline content", v.readContent("/ignored"));
    Assert.assertNull(v.file());
    // only the first 6 characters, e.g. of a secret
    Assert.assertEquals("value:inline...", v.toString());
    Assert.assertEquals("value:ab...", FileOrValue.ofValue("ab").toString());
  }

  @Test
  public void fileRelativeToBasedir() throws Exception {
    Path dir = Files.createTempDirectory("xipki-fov-");
    Files.createDirectories(dir.resolve("etc"));
    Files.writeString(dir.resolve("etc/conf.txt"), "äöü content");

    FileOrValue relative = FileOrValue.ofFile("etc/conf.txt");
    Assert.assertEquals("äöü content", relative.readContent(dir.toString()));
    Assert.assertEquals("file:etc/conf.txt", relative.toString());

    FileOrValue absolute = FileOrValue.ofFile(dir.resolve("etc/conf.txt").toString());
    Assert.assertEquals("äöü content", absolute.readContent("/other"));
    Assert.assertEquals("äöü content", absolute.readContent());

    Assert.assertThrows(IOException.class,
        () -> FileOrValue.ofFile("etc/missing.txt").readContent(dir.toString()));
  }

  @Test
  public void setFileOrValue() throws Exception {
    FileOrValue v = FileOrValue.ofValue("a");
    v.setFile("f.txt");
    Assert.assertEquals("f.txt", v.file());
    Assert.assertNull(v.value());
    v.setValue("b");
    Assert.assertEquals("b", v.value());
    Assert.assertNull(v.file());
    // blank means null or empty in xipki (Args.isBlank)
    Assert.assertThrows(IllegalArgumentException.class, () -> v.setFile(""));
  }

  @Test
  public void jsonRoundTrip() throws Exception {
    List<FileOrValue> list = Arrays.asList(FileOrValue.ofFile("a.txt"),
        FileOrValue.ofValue("b"));
    JsonList json = FileOrValue.toJson(list);
    JsonList parsedJson = JsonParser.parseMap(JsonBuilder.toJson(new JsonMap().put("l", json)),
        false).getList("l");
    List<FileOrValue> parsed = FileOrValue.parseList(parsedJson);
    Assert.assertEquals("a.txt", parsed.get(0).file());
    Assert.assertEquals("b", parsed.get(1).value());
    Assert.assertEquals(2, FileOrValue.parseArray(parsedJson).length);

    Assert.assertNull(FileOrValue.parse(null));
    Assert.assertNull(FileOrValue.parseList(null));
    Assert.assertNull(FileOrValue.toJson((List<FileOrValue>) null));
  }

  @Test
  public void invalidJsonRejected() throws Exception {
    // exactly one of file and value
    String[] invalid = {"{}", "{\"file\": \"a\", \"value\": \"b\"}"};
    for (String text : invalid) {
      JsonMap json = JsonParser.parseMap(text, false);
      try {
        FileOrValue.parse(json);
        Assert.fail(text + ": accepted");
      } catch (CodecException ex) {
        // expected
      } catch (RuntimeException ex) {
        throw new AssertionError(text + ": rejected with " + ex
            + " instead of a CodecException", ex);
      }
    }
  }

}
