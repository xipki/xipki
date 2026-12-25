// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.security.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.security.auth.Requestor;
import org.xipki.security.auth.Requestor.Protocol;
import org.xipki.security.auth.SimpleRequestorAuthenticator;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Tests the element {@code revokeCas} of {@link SimpleRequestorAuthenticator}.
 *
 * @author Lijun Liao (xipki)
 */
public class RevokeCasTest {

  @Test
  public void revokeCas() throws Exception {
    String conf = "{\"passwords\": [\n"
        + requestor("default", "[{\"ca\": \"ca1\", \"profiles\": [\"ALL\"]}]", null) + ",\n"
        + requestor("allca", "[{\"ca\": \"ALL\", \"profiles\": [\"tls\"]}]", null) + ",\n"
        + requestor("explicit", "[{\"ca\": \"ALL\", \"profiles\": [\"ALL\"]}]",
            "[\"ca1\", \"CA3\"]") + ",\n"
        + requestor("all", "[{\"ca\": \"ca1\", \"profiles\": [\"ALL\"]}]", "[\"all\"]")
        + ",\n"
        + requestor("none", "[{\"ca\": \"ca1\", \"profiles\": [\"ALL\"]}]", "[]")
        // ALL is case-insensitive everywhere
        + ",\n{\"user\": \"mixed\", \"password\": \"pwd\", \"protocols\": [\"aLl\"],\n"
        + " \"permissions\": [\"All\"], \"caProfiles\": [{\"ca\": \"aLL\", \"profiles\": "
        + "[\"alL\"]}], \"revokeCas\": [\"ca1\", \"All\"]}"
        + "]}";

    Path file = Files.createTempFile("xipki-requestors-", ".json");
    try {
      Files.write(file, conf.getBytes("UTF-8"));
      SimpleRequestorAuthenticator auth = new SimpleRequestorAuthenticator();
      auth.init(file.toString());

      // no revokeCas: the CAs of caProfiles
      Requestor r = auth.getPasswordRequestorByUser(Protocol.REST, "default");
      Assert.assertTrue(r.isRevokeCaPermitted("ca1"));
      Assert.assertTrue(r.isRevokeCaPermitted("CA1"));
      Assert.assertFalse(r.isRevokeCaPermitted("ca2"));
      Assert.assertFalse(r.isRevokeCaPermitted(null));

      // no revokeCas, caProfiles with ALL
      Assert.assertTrue(auth.getPasswordRequestorByUser(Protocol.REST, "allca")
          .isRevokeCaPermitted("anyCa"));

      // revokeCas restricts, although caProfiles allows all CAs
      r = auth.getPasswordRequestorByUser(Protocol.CMP, "explicit");
      Assert.assertTrue(r.isRevokeCaPermitted("ca1"));
      Assert.assertTrue(r.isRevokeCaPermitted("ca3"));
      Assert.assertFalse(r.isRevokeCaPermitted("ca2"));
      Assert.assertTrue(r.isCertprofilePermitted("ca2", "tls"));

      Assert.assertTrue(auth.getPasswordRequestorByUser(Protocol.CMP, "all")
          .isRevokeCaPermitted("ca2"));
      // an empty list: no CA
      Requestor none = auth.getPasswordRequestorByUser(Protocol.CMP, "none");
      Assert.assertFalse(none.isRevokeCaPermitted("ca1"));
      Assert.assertFalse(none.isRevokeCaPermitted("ca2"));

      for (Protocol p : Protocol.values()) {
        Requestor mixed = auth.getPasswordRequestorByUser(p, "mixed");
        Assert.assertNotNull(p.name(), mixed);
        for (Requestor.Permission perm : Requestor.Permission.values()) {
          Assert.assertTrue(perm.name(), mixed.isPermitted(perm));
        }
        Assert.assertTrue(mixed.isCertprofilePermitted("anyCa", "anyProfile"));
        Assert.assertTrue(mixed.isRevokeCaPermitted("anyCa"));
      }
    } finally {
      Files.deleteIfExists(file);
    }
  }

  private static String requestor(String user, String caProfiles, String revokeCas) {
    return "{\"user\": \"" + user + "\", \"password\": \"pwd\", \"protocols\": [\"ALL\"],\n"
        + " \"permissions\": [\"ALL\"], \"caProfiles\": " + caProfiles
        + (revokeCas == null ? "" : ", \"revokeCas\": " + revokeCas) + "}";
  }

}
