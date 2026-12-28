// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import org.junit.jupiter.api.Test;
import org.xipki.asn1.x509.BasicConstraints;
import org.xipki.asn1.x509.Extension;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.mgmt.web.ca.CaManagerTestProxy;
import org.xipki.mgmt.web.controller.CaController;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.service.CaCertificateValidationService;
import org.xipki.mgmt.web.service.CaConfigurationService;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Real signatures and PKIX validation, ported from the original backend regression tests.
 *
 * @author palos.chen@trustasia.com
 */
class CaCertificateValidationServiceTest {

  private static final Instant NOW = Instant.parse("2026-10-27T00:00:00Z");

  @Test
  void caDownloadsSupportX509AndC509() throws Exception {
    var key = rsa();
    var root = ca(key, key, "CN=Root", "CN=Root", 1, -60, 3600, 1);
    // XiPKI pkix-cbor test vector c509-test-vectors-05/cert/ca/c509cert-t2.bin.
    var c509 = CertVariant.ofC509(new C509Cert(null, Base64.decode(
        "iwJBAQX2Gmd0hYAaazbsf2d0ZXN0IGNhDFggWpQUrFbRtq8Mlm/FO5R2tcldDuqu"
            + "92TZ7+httzIMNuGIAVQDadcflv4SWKdGrCsgjnVubR0+2SEYYANrZXhhbXBsZS5jb20jIEA=",
        Base64.DecodeOption.BASE64_ONLY)));
    var entry = new CaEntry(new BaseCaInfo("PKCS12", new Permissions(0)),
        new NameId(null, "root"), null);
    entry.setCert(root);
    var chain = new ArrayList<CertVariant>();
    var manager = CaManagerTestProxy.create((method, args) -> {
      switch (method.getName()) {
        case "getCa":
          return entry;
        case "getCaCerts":
          return chain;
        default:
          throw new AssertionError(method.getName());
      }
    });
    var service = new CaManagementService(manager);
    var access = new AccessControl(service) {
      @Override
      public CaIdentity require(String permission, String name, String profile) {
        return new CaIdentity(name, "fingerprint");
      }
    };
    var controller = new CaController(service, new CaConfigurationService(service, null, null),
        access, null, null);
    assertArrayEquals(root.getEncoded(), controller.certificates("root", "der").body());
    assertArrayEquals(root.pemEncode(), controller.certificates("root", "pem").body());
    entry.setCert(c509);
    var der = controller.certificates("root", "der");
    assertArrayEquals(c509.getEncoded(), der.body());
    assertEquals("application/cbor", der.headers().get("Content-Type"));
    assertArrayEquals(c509.pemEncode(), controller.certificates("root", "pem").body());
    assertTrue(new String(c509.pemEncode(), StandardCharsets.US_ASCII)
        .startsWith("-----BEGIN C509 CERTIFICATE-----"));
  }

  @Test
  void chainIsNotVerifiedLocally() throws Exception {
    var rootKey = rsa();
    var root = ca(rootKey, rootKey, "CN=Root", "CN=Root", 1, -60, 3600, 1);
    // Signed by another key: the PKI Admin does not detect this, the CA does.
    var sub = ca(rsa(), rsa(), "CN=Root", "CN=Sub", 2, -60, 3600, 0);
    assertSame(root, CaCertificateValidationService.parent(sub, List.of(root)));
    assertEquals(List.of(sub, root), CaCertificateValidationService.chain(sub, List.of(root)));
    assertTrue(CaCertificateValidationService.selfSigned(root));
    assertFalse(CaCertificateValidationService.selfSigned(sub));
    assertNull(CaCertificateValidationService.parent(root, List.of(root)));
  }

  private static KeyPair rsa() throws Exception {
    var generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    return generator.generateKeyPair();
  }

  private static CertVariant ca(
      KeyPair subjectKey, KeyPair issuerKey, String issuer, String subject, int serial, long before,
      long after, int pathLen) throws Exception {
    return sign(builder(subjectKey, issuer, subject, serial, before, after, pathLen), issuerKey);
  }

  private static Builder builder(
      KeyPair key, String issuer, String subject, int serial, long before, long after,
      int pathLen) {
    var builder = new Builder(key, issuer, subject, serial, before, after);
    builder.extension("2.5.29.19", true, new BasicConstraints(pathLen));
    builder.extension("2.5.29.15", true, new Asn1BitString(new int[] {5, 6}));
    return builder;
  }

  private static CertVariant sign(Builder builder, KeyPair issuer) throws Exception {
    return TestCertificates.issue(
        builder.key.getPublic(), issuer.getPrivate(),
        builder.subject, builder.issuer, BigInteger.valueOf(builder.serial),
        NOW.plusSeconds(builder.before), NOW.plusSeconds(builder.after),
        builder.extensions);
  }

  private static final class Builder {
    final KeyPair key;
    final String issuer, subject;
    final int serial;
    final long before, after;
    final List<byte[]> extensions = new ArrayList<>();

    Builder(KeyPair key, String issuer, String subject, int serial, long before, long after) {
      this.key = key;
      this.issuer = issuer;
      this.subject = subject;
      this.serial = serial;
      this.before = before;
      this.after = after;
    }

    void extension(String oid, boolean critical, Asn1Encodable value) {
      extensions.add(Extension.createNoParse(new Asn1Oid(oid), critical, value).getEncoded());
    }
  }
}
