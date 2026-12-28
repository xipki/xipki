// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import org.junit.jupiter.api.Test;
import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.KeypairGenEntry;
import org.xipki.codec.Base64;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.KeySpec;
import org.xipki.mgmt.web.ca.CaManagerTestProxy;
import org.xipki.mgmt.web.controller.KeypairGenController;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.dto.CaConfigurationRequest;
import org.xipki.mgmt.web.dto.CaKeyRequest;
import org.xipki.mgmt.web.dto.NameTypeConfDto;
import org.xipki.mgmt.web.service.CaConfigurationMapper;
import org.xipki.mgmt.web.service.CaKeyMaterialService;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.mgmt.web.service.CertificateMaterial;
import org.xipki.mgmt.web.service.ProfileCapabilities.CertLevel;
import org.xipki.mgmt.web.service.ProfileCapabilitiesService;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.misc.NameId;

import java.nio.charset.StandardCharsets;
import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Domain contract tests.
 *
 * @author palos.chen@trustasia.com
 */
class DomainContractsTest {

  @Test
  void missingCaKeypairGeneratorHasActionableConflict() throws Exception {
    var ca = new CaEntry(
        new BaseCaInfo("PKCS12", new Permissions(0)), new NameId(null, "child"), null);
    CaManager manager =
        (CaManager)
            Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {CaManager.class},
                (proxy, method, args) -> ca);
    var error =
        assertThrows(
            ApiException.class,
            () -> CertificateMaterial.requireKeypairGenerator(manager, "child"));
    assertEquals(409, error.status());
    assertTrue(error.getMessage().contains("keypair generator"));
    ca.base().setKeypairGenNames(List.of("software"));
    assertDoesNotThrow(() -> CertificateMaterial.requireKeypairGenerator(manager, "child"));
  }

  @Test
  void profileCapabilitiesComeFromConfigurationAndRejectInvalidPathLength() {
    var profiles =
        Map.of(
            "sub",
                "{\"certLevel\":\"SubCA\",\"extensions\":[{\"type\":\"BasicConstraints\","
                    + "\"basicConstraints\":{\"pathLen\":0}}],\"keyAlgorithms\":[\"RSA2048\"]}",
            "bad", "{\"certLevel\":\"SubCA\",\"basicConstraints\":{\"pathLen\":2147483648}}",
            "decimal", "{\"certLevel\":\"SubCA\",\"basicConstraints\":{\"pathLen\":1.0}}",
            "root", "{\"certLevel\":\"RootCA\"}");
    CaManager manager =
        (CaManager)
            Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {CaManager.class},
                (proxy, method, args) -> {
                  if (!method.getName().equals("getCertprofile")) {
                    throw new UnsupportedOperationException();
                  }
                  String name = (String) args[0];
                  return profiles.containsKey(name)
                      ? new CertprofileEntry(new NameId(null, name), "xijson", profiles.get(name))
                      : null;
                });
    var service = new ProfileCapabilitiesService(manager);
    var sub = service.describe("sub");
    assertEquals(CertLevel.SUB_CA, sub.level());
    assertEquals(0, sub.pathLenConstraint());
    assertEquals(Set.of("RSA2048"), sub.keyAlgorithms());
    assertEquals(CertLevel.ROOT_CA, service.describe("root").level());
    for (var name : List.of("bad", "decimal", "missing")) {
      assertEquals(CertLevel.UNKNOWN, service.describe(name).level());
    }
  }

  @Test
  void mtcControlIsMappedAndValidated() {
    var mapper = new CaConfigurationMapper();
    var config = new CaConfigurationRequest();
    // without MTC control the JSON encoding (idempotency hash input) is unchanged
    assertTrue(!org.xipki.mgmt.web.core.Json.write(config).contains("mtcControl"));

    config.setMtcControl("caid=32473.1,batch.interval=1s");
    assertTrue(org.xipki.mgmt.web.core.Json.write(config).contains("\"mtcControl\""));
    assertEquals("caid=32473.1,batch.interval=1s", mapper.change("alpha", config).mtcControl());
    var created = mapper.create("PKCS12", config, null);
    assertEquals("32473.1", created.mtcControl().caId());

    // the server rejects the removal, the mapper rejects invalid controls
    config.setMtcControl("NULL");
    assertThrows(IllegalArgumentException.class, () -> mapper.change("alpha", config));
    config.setMtcControl("batch.interval=1s");
    assertThrows(IllegalArgumentException.class, () -> mapper.change("alpha", config));
  }

  @Test
  void configurationDefaultsInactiveAndChangesDoNotReplaceOmittedSigner() {
    var mapper = new CaConfigurationMapper();
    assertEquals(CaStatus.inactive, mapper.create("PKCS12", null, null).status());
    var config = new CaConfigurationRequest();
    config.setStatus(" inactive ");
    config.setSerialNoLen(16);
    config.setPermissions(List.of(" enroll_cert "));
    config.setValidityMode(" STRICT ");
    config.setMaxValidity(" 12d ");
    config.setKeypairGenNames(List.of(" software "));
    config.setCrlSignerName(" signer ");
    var change = mapper.change("alpha", config);
    var created = mapper.create("PKCS12", config, null);
    assertEquals(CaStatus.inactive, created.status());
    assertEquals(List.of("enroll_cert"), created.permissions().toPermissionTexts());
    assertEquals(created.validityMode(), change.validityMode());
    assertEquals(created.maxValidity(), change.maxValidity());
    assertEquals(List.of("enroll_cert"), change.permissions());
    assertEquals(List.of("software"), change.keypairGenNames());
    assertEquals("signer", change.crlSignerName());
    assertNull(change.signerConf());
    assertNull(change.signerType());
    assertEquals(16, change.serialNoLen());
    config.setSignerConf("keystore=file:/etc/passwd,password=secret");
    assertThrows(IllegalArgumentException.class, () -> mapper.change("alpha", config));
    config.setSignerConf(null);
    config.setPermissions(List.of(" 1073741824 "));
    assertThrows(IllegalArgumentException.class, () -> mapper.change("alpha", config));
  }

  @Test
  void pkcs12IsForwardedUnchangedAndKeyGenerationAndFileModuleAreRejected() throws Exception {
    var service = new CaKeyMaterialService();
    var key = new CaKeyRequest();
    key.setMode(" generate ");
    assertThrows(IllegalArgumentException.class, () -> service.prepare(key));

    key.setMode(" pkcs12 ");
    // not a keystore
    key.setPkcs12(Base64.encodeToString("no keystore".getBytes(StandardCharsets.UTF_8)));
    key.setPassword(" secret ");
    assertEquals(400, assertThrows(ApiException.class, () -> service.prepare(key)).status());

    byte[] keystore = KeyUtil.generateX509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters(" secret ".toCharArray())).keystore();
    key.setPkcs12(Base64.encodeToString(keystore));
    for (String password : new String[] {null, "", "  ", "secret", "wrong"}) {
      key.setPassword(password);
      assertEquals(400, assertThrows(ApiException.class, () -> service.prepare(key)).status());
    }
    key.setPassword(" secret ");
    var material = service.prepare(key);
    assertEquals("PKCS12", material.type());
    var pairs = new ConfPairs(material.conf());
    assertEquals("base64:" + Base64.encodeToString(keystore), pairs.value("keystore"));
    assertEquals(" secret ", pairs.value("password"));
    assertNull(pairs.value("key-label"));
    assertNull(pairs.value("algo"));
    key.setKeyAlias(" no-such-alias ");
    assertEquals(400, assertThrows(ApiException.class, () -> service.prepare(key)).status());
    String alias = KeyUtil.loadPKCS12KeyStore(keystore, " secret ".toCharArray())
        .aliases().iterator().next();
    key.setKeyAlias(" " + alias + " ");
    key.setSignatureAlgorithm(" SHA256withECDSA ");
    pairs = new ConfPairs(service.prepare(key).conf());
    assertEquals(alias, pairs.value("key-label"));
    assertEquals("SHA256withECDSA", pairs.value("algo"));

    key.setMode("pkcs11");
    key.setModule("file:/etc/passwd");
    key.setSlotIndex(0);
    key.setKeyLabel("ca");
    assertThrows(IllegalArgumentException.class, () -> service.prepare(key));
  }

  @Test
  void resourceCreationAndUpdatesTrimIdentifiersAndPreserveConfiguration() throws Exception {
    var request = Json.read(
        "{\"name\":\" gen \",\"type\":\" custom \","
            + "\"conf\":\"  mode=test  \",\"replaceConf\":true}",
        NameTypeConfDto.class);
    var manager = CaManagerTestProxy.create((method, args) -> {
      switch (method.getName()) {
        case "addKeypairGen":
          var entry = (KeypairGenEntry) args[0];
          assertEquals("gen", entry.name());
          assertEquals("custom", entry.type());
          assertEquals("  mode=test  ", entry.conf());

          break;
        case "changeKeypairGen":
          assertEquals("legacy", args[0]);
          assertEquals("custom", args[1]);
          assertEquals("  mode=test  ", args[2]);

          break;
        default:
          throw new AssertionError(method);
      }
      return null;
    });
    var controller = new KeypairGenController(new CaManagementService(manager));
    controller.addKeypairGen(request);
    controller.updateKeypairGen("legacy", request);
  }

  @Test
  void certificateSerialAndTimesAreStrictBeforeRemoteMutation() {
    assertThrows(IllegalArgumentException.class, () -> CertificateMaterial.serial("-1"));
    assertThrows(IllegalArgumentException.class, () -> CertificateMaterial.serial("0"));
    assertEquals(new BigInteger("a1", 16), CertificateMaterial.serial("a1"));
    assertEquals(Instant.parse("2026-10-27T00:00:00Z"),
        CertificateMaterial.time(" 2026-10-27T00:00:00Z\t"));
    assertThrows(
        IllegalArgumentException.class,
        () -> CertificateMaterial.time("2026-10-27T00:00:00+08:00"));
    assertThrows(
        IllegalArgumentException.class, () -> CertificateMaterial.range(Instant.MAX, Instant.MIN));
  }
}
