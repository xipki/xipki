// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.crypto.core.CertFormat;
import org.xipki.qa.ca.CertprofileQa;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.stream.Stream;

/**
 * Initialization of the QA checker {@link C509CertprofileQa}: the profile must be initialized
 * for C509, not for X.509.
 *
 * @author Lijun Liao (xipki)
 */
public class C509CertprofileQaTest {

  private static final String QA_DIR =
      "../assemblies/xipki-qa/src/assembly/unfiltered/c509/xipki-qa-cli/qa";

  /** The value of a constant extension is CBOR-encoded. */
  @Test
  public void constantExtension() throws Exception {
    new CertprofileQa(CertFormat.C509, profile("{\"type\": \"INTEGER\", \"value\": \"1\"}"));
    // RAW: 0xf6, CBOR null
    new CertprofileQa(CertFormat.C509, profile("{\"type\": \"RAW\", \"value\": \"9g==\"}"));
    // RAW: 0500, the DER encoding of NULL is not a single CBOR item
    String derRaw = profile("{\"type\": \"RAW\", \"value\": \"BQA=\"}");
    Assert.assertThrows(CertprofileException.class,
        () -> new CertprofileQa(CertFormat.C509, derRaw));
  }

  @Test
  public void qaProfiles() throws Exception {
    try (Stream<Path> files = Files.list(Paths.get(QA_DIR, "certprofile"))) {
      for (Path file : (Iterable<Path>) files.sorted()::iterator) {
        try {
          new CertprofileQa(CertFormat.C509, Files.readAllBytes(file));
        } catch (CertprofileException ex) {
          throw new AssertionError(file.getFileName().toString(), ex);
        }
      }
    }
  }

  private static String profile(String constant) {
    return "{\"certLevel\": \"EndEntity\", \"validity\": \"1y\", \"notBeforeTime\": \"current\","
        + " \"subject\": [{\"type\": \"commonName\"}],"
        + " \"extensions\": [{\"type\": \"InhibitAnyPolicy\", \"required\": true,"
        + " \"critical\": true, \"constant\": " + constant + "}]}";
  }

}
