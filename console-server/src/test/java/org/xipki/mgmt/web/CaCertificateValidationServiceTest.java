// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import org.junit.jupiter.api.Test;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.BasicConstraints;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralSubtree;
import org.xipki.asn1.x509.GeneralSubtrees;
import org.xipki.asn1.x509.NameConstraints;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.mgmt.web.ca.CaManagerTestProxy;
import org.xipki.mgmt.web.controller.CaController;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.service.CaCertificateValidationService;
import org.xipki.mgmt.web.service.CaCertificateValidationService.ValidationPurpose;
import org.xipki.mgmt.web.service.CaConfigurationService;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.mgmt.web.service.EnrollmentKeys;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.misc.NameId;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Real signatures and PKIX validation, ported from the original backend regression tests.
 *
 * @author palos.chen@trustasia.com
 */
class CaCertificateValidationServiceTest {

  private static final Instant NOW = Instant.parse("2026-10-27T00:00:00Z");

  @Test
  void caDownloadsRequireX509ForBothTheCaAndEachPemChainEntry() throws Exception {
    var key = rsa();
    var root = ca(key, key, "CN=Root", "CN=Root", 1, -60, 3600, 1);
    // XiPKI pkix-cbor test vector c509-test-vectors-05/cert/ca/c509cert-t2.bin.
    var c509 = CertVariant.ofC509(new C509Cert(null, Base64.getDecoder().decode(
        "iwJBAQX2Gmd0hYAaazbsf2d0ZXN0IGNhDFggWpQUrFbRtq8Mlm/FO5R2tcldDuqu"
            + "92TZ7+httzIMNuGIAVQDadcflv4SWKdGrCsgjnVubR0+2SEYYANrZXhhbXBsZS5jb20jIEA=")));
    var entry = new CaEntry(new BaseCaInfo("PKCS12", new Permissions(0)),
        new NameId(null, "root"), null);
    entry.setCert(root);
    var chain = new ArrayList<CertVariant>();
    var manager = CaManagerTestProxy.create((method, args) -> switch (method.getName()) {
      case "getCa" -> entry;
      case "getCaCerts" -> chain;
      default -> throw new AssertionError(method.getName());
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
    chain.add(root);
    chain.add(c509);
    assertThrows(CaMgmtException.class, () -> controller.certificates("root", "pem"));
    chain.removeLast();
    entry.setCert(c509);
    assertThrows(CaMgmtException.class, () -> controller.certificates("root", "der"));
    assertThrows(CaMgmtException.class, () -> controller.certificates("root", "pem"));
  }

  @Test
  void validatesSignedSubCaChainAndRejectsWrongParent() throws Exception {
    var rootKey = rsa();
    var subKey = rsa();
    var root = ca(rootKey, rootKey, "CN=Root", "CN=Root", 1, -3600, 86400, 1);
    var sub = ca(subKey, rootKey, "CN=Root", "CN=Sub", 2, -60, 3600, 0);
    var service = new CaCertificateValidationService();
    var valid =
        service.validate(sub, List.of(root), Optional.of(root), NOW, ValidationPurpose.SUB_CA);
    assertTrue(valid.valid(), valid.diagnostic());
    assertEquals(List.of(sub, root), valid.chain());
    assertEquals(0, valid.pathLength());
    assertEquals("CN=Root", valid.issuer());
    var unrelatedKey = rsa();
    var unrelated = ca(unrelatedKey, unrelatedKey, "CN=Other", "CN=Other", 9, -3600, 86400, 1);
    var invalid =
        service.validate(sub, List.of(root), Optional.of(unrelated), NOW, ValidationPurpose.SUB_CA);
    assertFalse(invalid.valid());
    assertTrue(invalid.diagnostic().contains("expected parent"));
  }

  @Test
  void enforcesRootNameConstraintsAndUnknownCriticalExtensions() throws Exception {
    var key = rsa();
    var builder = builder(key, "CN=ConstrainedRoot", "CN=ConstrainedRoot", 91, -60, 86400, 1);
    builder.extension(
        "2.5.29.30", true,
        new NameConstraints(new GeneralSubtrees(new GeneralSubtree(GeneralName.ofDirectoryName(
            X500Name.fromEncoded(new X500Principal("O=Allowed").getEncoded())))), null));
    var root = sign(builder, key);
    var sub = ca(rsa(), key, "CN=ConstrainedRoot", "O=Forbidden,CN=Sub", 92, -60, 3600, 0);
    var validator = new CaCertificateValidationService();
    assertFalse(
        validator
            .validate(sub, List.of(root), Optional.of(root), NOW, ValidationPurpose.SUB_CA)
            .valid());
    builder.extension(
        "1.2.3.4.5.6.7", true, new Asn1Utf8String("unsupported"));
    var unknownCritical = sign(builder, key);
    assertFalse(
        validator
            .validate(unknownCritical, List.of(), Optional.empty(), NOW, ValidationPurpose.IMPORT)
            .valid());
  }

  @Test
  void rejectsEndEntityAndMissingKeyCertSignBeforeAcceptingCaMaterial() throws Exception {
    var key = rsa();
    var builder = new Builder(key, "CN=InvalidCA", "CN=InvalidCA", 71, -60, 3600);
    builder.extension("2.5.29.19", true, new BasicConstraints(false));
    builder.extension("2.5.29.15", true, new Asn1BitString(new int[] {0}));
    var validator = new CaCertificateValidationService();
    var result =
        validator.validate(
            sign(builder, key), List.of(), Optional.empty(), NOW, ValidationPurpose.IMPORT);
    assertFalse(result.valid());
    assertTrue(result.diagnostic().contains("not a CA"));
    var noSign = new Builder(key, "CN=InvalidCA", "CN=InvalidCA", 72, -60, 3600);
    noSign.extension("2.5.29.19", true, new BasicConstraints(1));
    noSign.extension("2.5.29.15", true, new Asn1BitString(new int[] {0}));
    result =
        validator.validate(
            sign(noSign, key), List.of(), Optional.empty(), NOW, ValidationPurpose.IMPORT);
    assertFalse(result.valid());
    assertTrue(result.diagnostic().contains("keyCertSign"));
  }

  @Test
  void futureMaterialCanBeImportedInactiveButCannotBeActivatedAndExpiredIsRejected()
      throws Exception {
    var key = rsa();
    var validator = new CaCertificateValidationService();
    var future = ca(key, key, "CN=Future", "CN=Future", 19, 3600, 7200, 1);
    assertTrue(
        validator
            .validate(future, List.of(), Optional.empty(), NOW, ValidationPurpose.IMPORT)
            .valid());
    assertFalse(
        validator
            .validate(future, List.of(), Optional.empty(), NOW, ValidationPurpose.ACTIVATE)
            .valid());
    var expired = ca(key, key, "CN=Expired", "CN=Expired", 20, -7200, -3600, 1);
    var result =
        validator.validate(expired, List.of(), Optional.empty(), NOW, ValidationPurpose.IMPORT);
    assertFalse(result.valid());
    assertTrue(result.diagnostic().contains("expired"));
  }

  @Test
  void rejectsDuplicateUnrelatedAndExpiredIssuersAndExcessivePathLength() throws Exception {
    var rootKey = rsa();
    var otherKey = rsa();
    var root = ca(rootKey, rootKey, "CN=Root", "CN=Root", 31, -60, 86400, 1);
    var other = ca(otherKey, otherKey, "CN=Other", "CN=Other", 33, -60, 86400, 1);
    var sub = ca(rsa(), rootKey, "CN=Root", "CN=Sub", 35, -60, 3600, 0);
    var validator = new CaCertificateValidationService();
    assertFalse(
        validator
            .validate(sub, List.of(root, root), Optional.empty(), NOW, ValidationPurpose.IMPORT)
            .valid());
    assertFalse(
        validator
            .validate(sub, List.of(root, other), Optional.empty(), NOW, ValidationPurpose.IMPORT)
            .valid());
    var expiredRoot = ca(rootKey, rootKey, "CN=Root", "CN=Root", 37, -3600, -60, 1);
    assertFalse(
        validator
            .validate(sub, List.of(expiredRoot), Optional.empty(), NOW, ValidationPurpose.IMPORT)
            .valid());
    var noSubCaRoot = ca(rootKey, rootKey, "CN=Root", "CN=Root", 38, -60, 86400, 0);
    var result =
        validator.validate(
            sub, List.of(noSubCaRoot), Optional.empty(), NOW, ValidationPurpose.SUB_CA);
    assertFalse(result.valid());
    assertTrue(result.diagnostic().contains("path length"));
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
    return EnrollmentKeys.issue(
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
