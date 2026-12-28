// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.registry.ConstRDNAttributeType;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ctrl.ExtensionControl;
import org.xipki.ca.api.profile.ctrl.ExtensionsControl;
import org.xipki.ca.api.profile.ctrl.SubjectDnSpec;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.TripleState;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.ExtensionValueVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.conf.FileOrValue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Unit test of {@link CaUtil}.
 *
 * @author Lijun Liao (xipki)
 */
public class CaUtilTest {

  @Test
  public void sortExtensionTypes() throws Exception {
    // predefined position, id-ce, other OID, PEN, no OID
    List<ExtensionID> expected = List.of(
        ExtensionID.subjectKeyIdentifier, ExtensionID.keyUsage, ExtensionID.inhibitAnyPolicy,
        ExtensionID.ocspNoCheck, ExtensionID.ofOid(new Asn1Oid("1.3.6.1.4.1.12345.1")));
    List<ExtensionID> reversed = new ArrayList<>(expected);
    Collections.reverse(reversed);

    ExtensionValues values = extensionValues(reversed);
    Assert.assertEquals(expected,
        new ArrayList<>(CaUtil.sortExtensionTypes(values, control(reversed, false))));

    // the order of the profile, which may have more types than the certificate
    List<ExtensionID> profileTypes = new ArrayList<>(reversed);
    profileTypes.add(1, ExtensionID.basicConstraints);
    Assert.assertEquals(reversed,
        new ArrayList<>(CaUtil.sortExtensionTypes(values, control(profileTypes, true))));

    // a C509 extension without OID
    ExtensionID noOid = ExtensionID.ofId(999999);
    values = extensionValues(List.of(noOid, ExtensionID.keyUsage));
    Assert.assertEquals(List.of(ExtensionID.keyUsage, noOid), new ArrayList<>(
        CaUtil.sortExtensionTypes(values, control(List.of(noOid), false))));

    Assert.assertTrue(CaUtil.sortExtensionTypes(null, null).isEmpty());
  }

  private static ExtensionsControl control(List<ExtensionID> types, boolean keepOrder) {
    return new ExtensionsControl(types.stream()
        .map(m -> new ExtensionControl(m, false, true, TripleState.optional))
        .collect(Collectors.toList()), keepOrder);
  }

  private static ExtensionValues extensionValues(List<ExtensionID> types) throws Exception {
    ExtensionValues values = new ExtensionValues();
    for (ExtensionID type : types) {
      values.addExtension(type, new ExtensionValueBundle(false,
          ExtensionValueVariant.ofNull(CertFormat.X509)));
    }
    return values;
  }

  @Test
  public void checkCrlControl() throws Exception {
    CrlControl required = new CrlControl(CrlControl.KEY_INVALIDITY_DATE + "=required");
    CrlControl optional = new CrlControl(CrlControl.KEY_INVALIDITY_DATE + "=optional");
    CaUtil.checkCrlControl(CertFormat.X509, required);
    CaUtil.checkCrlControl(CertFormat.C509, optional);
    CaUtil.checkCrlControl(CertFormat.C509, null);
    Assert.assertThrows(InvalidConfException.class,
        () -> CaUtil.checkCrlControl(CertFormat.C509, required));
  }

  @Test
  public void sortNameFollowsTheForwardOrder() {
    NameVariant sorted = CaUtil.sortName(
        NameVariant.ofX509(new X500Name("CN=cn,OU=ou,O=o,C=DE")));
    List<Asn1Oid> forward = SubjectDnSpec.getForwardDNs().stream()
        .map(dn -> dn.id().nonNullOid()).collect(Collectors.toList());

    List<RDN> rdns = sorted.x509().getRDNs();
    Assert.assertEquals(4, rdns.size());
    for (int i = 1; i < rdns.size(); i++) {
      int prev = forward.indexOf(rdns.get(i - 1).getFirst().getType());
      int curr = forward.indexOf(rdns.get(i).getFirst().getType());
      Assert.assertTrue("RDN order at index " + i, prev < curr);
    }

    // sorting is idempotent
    Assert.assertEquals(sorted, CaUtil.sortName(sorted));
  }

  @Test
  public void sortNameKeepsMultipleRdnsOfSameType() {
    NameVariant sorted = CaUtil.sortName(
        NameVariant.ofX509(new X500Name("CN=cn,OU=ou2,OU=ou1,C=DE")));
    List<RDN> ous = sorted.x509().getRDNs(X500Name.OU);
    Assert.assertEquals(2, ous.size());
    Assert.assertEquals(4, sorted.size());
  }

  @Test
  public void c509SortName() {
    NameVariant sorted = CaUtil.sortName(NameVariant.ofC509("CN=cn,OU=ou,O=o,C=DE"));
    long[] types = sorted.c509().attributeTypes();
    Assert.assertEquals(4, types.length);
    List<Long> forward = SubjectDnSpec.getForwardDNs().stream()
        .map(dn -> dn.id().longId()).collect(Collectors.toList());
    for (int i = 1; i < types.length; i++) {
      Assert.assertTrue("RDN order at index " + i,
          forward.indexOf(types[i - 1]) < forward.indexOf(types[i]));
    }
    // sorting is idempotent
    Assert.assertEquals(sorted, CaUtil.sortName(sorted));

    // multiple RDNs of the same type
    sorted = CaUtil.sortName(NameVariant.ofC509("CN=cn,OU=ou2,OU=ou1,C=DE"));
    Assert.assertEquals(2,
        sorted.c509().getAttribute(ConstRDNAttributeType.organizationalUnit).length);
    Assert.assertEquals(4, sorted.size());
  }

  @Test
  public void canonicalizeSignerConfWithoutKeystoreIsUnchanged() throws Exception {
    String conf = "algo=SHA256withECDSA,slot=0,key-label=ca1";
    Assert.assertSame(conf, CaUtil.canonicalizeSignerConf(conf, "."));
  }

  @Test
  public void canonicalizeSignerConfInlinesKeystoreFile() throws Exception {
    Path dir = Files.createTempDirectory("xipki-cautil-test");
    byte[] keystore = "dummy keystore".getBytes(StandardCharsets.UTF_8);
    Files.write(dir.resolve("ca.p12"), keystore);

    String conf = CaUtil.canonicalizeSignerConf(
        "algo=SHA256withECDSA,password=CHANGEIT,keystore=file:ca.p12", dir.toString());
    ConfPairs pairs = new ConfPairs(conf);
    Assert.assertEquals("base64:" + Base64.encodeToString(keystore), pairs.value("keystore"));
    Assert.assertEquals("CHANGEIT", pairs.value("password"));
    Assert.assertEquals(SignAlgo.ofName("SHA256withECDSA").jceName(), pairs.value("algo"));

    // already inlined: stays the same
    Assert.assertEquals(conf, CaUtil.canonicalizeSignerConf(conf, dir.toString()));

    // non-existing file
    Assert.assertThrows(CaMgmtException.class, () -> CaUtil.canonicalizeSignerConf(
        "password=CHANGEIT,keystore=file:missing.p12", dir.toString()));
  }

  @Test
  public void canonicalizeSignerConfRejectsUnknownAlgo() {
    Assert.assertThrows(CaMgmtException.class, () -> CaUtil.canonicalizeSignerConf(
        "algo=NoSuchAlgo,keystore=base64:AAAA", "."));
  }

  @Test
  public void fileOrValue() throws Exception {
    ByteArrayOutputStream bout = new ByteArrayOutputStream();
    String longContent = "x".repeat(256);
    try (ZipOutputStream zip = new ZipOutputStream(bout)) {
      Assert.assertNull(CaUtil.createFileOrValue(zip, null, "a.txt"));
      Assert.assertNull(CaUtil.createFileOrValue(zip, "", "a.txt"));

      FileOrValue small = CaUtil.createFileOrValue(zip, "short", "small.txt");
      Assert.assertEquals("short", small.value());
      Assert.assertNull(small.file());

      FileOrValue large = CaUtil.createFileOrValue(zip, longContent, "large.txt");
      Assert.assertNull(large.value());
      Assert.assertEquals("large.txt", large.file());
    }

    Assert.assertEquals(List.of("large.txt"), zipEntryNames(bout.toByteArray()));
    Assert.assertEquals(longContent, new String(
        zipEntry(bout.toByteArray(), "large.txt"), StandardCharsets.UTF_8));
  }

  @Test
  public void fileOrBinary() throws Exception {
    ByteArrayOutputStream bout = new ByteArrayOutputStream();
    byte[] smallBytes = new byte[255];
    byte[] largeBytes = new byte[256];
    Arrays.fill(largeBytes, (byte) 7);
    try (ZipOutputStream zip = new ZipOutputStream(bout)) {
      Assert.assertNull(CaUtil.createFileOrBinary(zip, null, "a.bin"));
      Assert.assertNull(CaUtil.createFileOrBinary(zip, new byte[0], "a.bin"));
      Assert.assertNull(CaUtil.createFileOrBase64Value(zip, "", "a.bin"));

      FileOrBinary small = CaUtil.createFileOrBinary(zip, smallBytes, "small.bin");
      Assert.assertArrayEquals(smallBytes, small.binary());
      Assert.assertNull(small.file());

      FileOrBinary large = CaUtil.createFileOrBase64Value(zip,
          Base64.encodeToString(largeBytes), "large.bin");
      Assert.assertNull(large.binary());
      Assert.assertEquals("large.bin", large.file());
    }

    Assert.assertEquals(List.of("large.bin"), zipEntryNames(bout.toByteArray()));
    Assert.assertArrayEquals(largeBytes, zipEntry(bout.toByteArray(), "large.bin"));
  }

  @Test
  public void permissions() {
    Assert.assertEquals(List.of(PermissionConstants.getTextForCode(PermissionConstants.ALL)),
        CaUtil.getPermissions(PermissionConstants.ALL));

    List<String> list = CaUtil.getPermissions(
        PermissionConstants.ENROLL_CERT | PermissionConstants.REVOKE_CERT);
    Assert.assertEquals(2, list.size());
    Assert.assertTrue(list.contains(
        PermissionConstants.getTextForCode(PermissionConstants.ENROLL_CERT)));
    Assert.assertTrue(list.contains(
        PermissionConstants.getTextForCode(PermissionConstants.REVOKE_CERT)));

    Assert.assertTrue(CaUtil.getPermissions(0).isEmpty());
  }

  @Test
  public void asModifiableList() {
    List<String> list = CaUtil.asModifiableList("a", "b");
    list.add("c");
    Assert.assertEquals(List.of("a", "b", "c"), list);
  }

  @Test
  public void parseInvalidCert() {
    // input shorter than the PEM header "-----BEGIN"
    Assert.assertThrows(CaMgmtException.class, () -> CaUtil.parseCert(new byte[0]));
    Assert.assertThrows(CaMgmtException.class, () -> CaUtil.parseCert(new byte[]{1, 2, 3}));
    Assert.assertThrows(CaMgmtException.class,
        () -> CaUtil.parseCert("-----BEG".getBytes(StandardCharsets.US_ASCII)));
    Assert.assertThrows(CaMgmtException.class,
        () -> CaUtil.parseCert("AAAA".getBytes(StandardCharsets.US_ASCII)));
    Assert.assertThrows(CaMgmtException.class, () -> CaUtil.parseCert(new byte[32]));
    Assert.assertThrows(CaMgmtException.class, () -> CaUtil.parseCert(
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
            .getBytes(StandardCharsets.US_ASCII)));
  }

  private static List<String> zipEntryNames(byte[] zipBytes) throws Exception {
    List<String> names = new ArrayList<>();
    try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
      ZipEntry entry;
      while ((entry = zip.getNextEntry()) != null) {
        names.add(entry.getName());
      }
    }
    return names;
  }

  private static byte[] zipEntry(byte[] zipBytes, String name) throws Exception {
    try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
      ZipEntry entry;
      while ((entry = zip.getNextEntry()) != null) {
        if (entry.getName().equals(name)) {
          return zip.readAllBytes();
        }
      }
    }
    throw new AssertionError("ZIP entry " + name + " not found");
  }

}
