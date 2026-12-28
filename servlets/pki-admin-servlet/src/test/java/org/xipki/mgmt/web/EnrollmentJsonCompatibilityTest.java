// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import org.junit.jupiter.api.Test;
import org.xipki.codec.util.ConfPairs;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.dto.CaConfigurationRequest;
import org.xipki.mgmt.web.dto.CaEnrollmentDtos.Action;
import org.xipki.mgmt.web.dto.CaEnrollmentDtos.Certificate;
import org.xipki.mgmt.web.dto.CaEnrollmentDtos.Prepare;
import org.xipki.mgmt.web.dto.CaKeyRequest;
import org.xipki.mgmt.web.dto.ProfileAssociationRequest;
import org.xipki.mgmt.web.dto.RequestorAssociationRequest;
import org.xipki.mgmt.web.service.CaConfigurationMapper;
import org.xipki.mgmt.web.service.CaEnrollmentRepository.Data;
import org.xipki.mgmt.web.service.CaEnrollmentRepository.Operation;
import org.xipki.mgmt.web.service.CaEnrollmentRepository.Status;
import org.xipki.mgmt.web.service.CaKeyMaterialService;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author palos.chen@trustasia.com
 */
class EnrollmentJsonCompatibilityTest {

  // Captured from the original backend's new ObjectMapper().writeValueAsString(Prepare),
  // including null properties and declaration order; existing idempotency hashes depend on it.
  // The fields subject and key.algorithm were removed since the PKI Admin no longer creates keys
  // and CSRs.
  private static final String LEGACY =
      "{\"idempotencyKey\":\"existing-123\",\"purpose\":\"REGISTER_CA\","
          + "\"mode\":\"EXTERNAL\",\"name\":\"subca\",\"parentCa\":null,\"profile\":null,"
          + "\"csr\":null,\"notBefore\":null,\"notAfter\":null,"
          + "\"config\":{\"status\":\"inactive\",\"acceptUnknownRevocation\":null,"
          + "\"maxValidity\":null,\"signerType\":null,\"signerConf\":null,\"key\":null,"
          + "\"replaceSigner\":null,\"replaceCertificates\":null,\"crlControl\":null,"
          + "\"ctlogControl\":null,\"revokeSuspendedControl\":null,\"crlSignerName\":null,"
          + "\"keypairGenNames\":null,\"saveCert\":true,\"saveKeypair\":null,"
          + "\"validityMode\":null,\"permissions\":[\"enroll_cert\"],\"keepExpiredCertDays\":null,"
          + "\"expirationPeriod\":null,\"extraControl\":null,\"caUris\":null,\"encodedCert\":null,"
          + "\"encodedCertchain\":null,\"numCrls\":null,\"serialNoLen\":16},"
          + "\"key\":{\"mode\":\"pkcs11\",\"pkcs12\":null,\"password\":null,"
          + "\"keyAlias\":null,\"signatureAlgorithm\":null,\"module\":\"default\",\"slotIndex\":0,"
          + "\"keyId\":null,\"keyLabel\":\"CA-key\"}}";

  @Test
  void enrollmentHashInputMatchesLegacyJacksonIncludingNullsAndOrder() {
    var p = new Prepare();
    p.setIdempotencyKey("existing-123");
    p.setPurpose("REGISTER_CA");
    p.setMode("EXTERNAL");
    p.setName("subca");
    p.setConfig(new CaConfigurationRequest());
    p.getConfig().setStatus("inactive");
    p.getConfig().setSaveCert(true);
    p.getConfig().setPermissions(List.of("enroll_cert"));
    p.getConfig().setSerialNoLen(16);
    p.setKey(new CaKeyRequest());
    p.getKey().setMode("pkcs11");
    p.getKey().setModule("default");
    p.getKey().setSlotIndex(0);
    p.getKey().setKeyLabel("CA-key");
    assertEquals(LEGACY, Json.write(p));
    assertArrayEquals(LEGACY.getBytes(StandardCharsets.UTF_8), Json.bytes(p));
  }

  @Test
  void consumingPaddedEnrollmentFieldsPreservesOriginalHashInput() {
    String json = LEGACY.replace("enroll_cert", " enroll_cert ")
        .replace("pkcs11", " pkcs11 ").replace("default", " default ")
        .replace("CA-key", " CA-key ");
    var request = Json.read(json, Prepare.class);
    var config = new CaConfigurationMapper().create("PKCS11", request.getConfig(), null);
    assertEquals(List.of("enroll_cert"), config.permissions().toPermissionTexts());
    var material = new CaKeyMaterialService().prepare(request.getKey());
    var pairs = new ConfPairs(material.conf());
    assertEquals("default", pairs.value("module"));
    assertEquals(" CA-key ", pairs.value("key-label"));
    assertArrayEquals(json.getBytes(StandardCharsets.UTF_8), Json.bytes(request));
  }

  @Test
  void readsExistingPersistedEnrollmentMetadataAndInheritedActionFields() {
    var data =
        Json.read(
            "{\"name\":\"subca\",\"mode\":\"ONLINE\",\"certificateChain\":[\"issuer\"],"
                + "\"config\":{\"status\":\"inactive\"},\"acceptUnknownRevocation\":true}",
            Data.class);
    assertEquals("subca", data.getName());
    assertEquals(List.of("issuer"), data.getCertificateChain());
    assertEquals("inactive", data.getConfig().getStatus());
    assertTrue(data.isAcceptUnknownRevocation());
    var restored = Json.read(Json.write(data), Data.class);
    assertEquals(Json.write(data), Json.write(restored));
    var action = Json.read("{\"version\":7,\"certificate\":\"cert\"}", Certificate.class);
    assertEquals(7L, action.getVersion());
    assertEquals("cert", action.getCertificate());
    assertThrows(
        IllegalArgumentException.class, () -> Json.read("{\"version\":\"7\"}", Action.class));
    assertThrows(
        IllegalArgumentException.class,
        () -> Json.read("{\"signerConfig\":null}", CaConfigurationRequest.class));
  }

  @Test
  void persistedAndReturnedMetadataKeepLegacyFieldOrderAndDefaults() {
    var data = Json.read("{}", Data.class);
    data.setName("subca");
    String expected = "{\"name\":\"subca\",\"mode\":null,\"parentCa\":null,"
        + "\"parentFingerprint\":null,\"profile\":null,\"profileHash\":null,\"csr\":null,"
        + "\"csrFingerprint\":null,\"subjectKeyFingerprint\":null,\"notBefore\":null,"
        + "\"notAfter\":null,\"certificate\":null,\"diagnostic\":null,\"stage\":null,"
        + "\"keyType\":null,\"module\":null,\"keyId\":null,\"keyLabel\":null,"
        + "\"signatureAlgorithm\":null,\"slotIndex\":null,\"issuedSubject\":null,"
        + "\"issuedIssuer\":null,\"issuedNotBefore\":null,\"issuedNotAfter\":null,"
        + "\"issuedPathLength\":null,\"certificateChain\":[],\"config\":null,"
        + "\"acceptUnknownRevocation\":false}";
    assertEquals(expected, Json.write(data));
    var operation = new Operation("id", 1L, "REGISTER_CA", Status.PREPARED, 1L, data);
    String response = "{\"operationId\":\"id\",\"ownerId\":1,\"purpose\":\"REGISTER_CA\","
        + "\"status\":\"PREPARED\",\"version\":1,\"data\":" + expected + "}";
    assertEquals(response, Json.write(operation));
    assertNull(Json.read("{\"certificateChain\":null}", Data.class).getCertificateChain());
    assertThrows(IllegalArgumentException.class, () -> Json.read("{\"typo\":null}", Data.class));
  }

  @Test
  void strictAssociationFieldsKeepDefaultsAndRejectCoercion() {
    var request = Json.read("{}", RequestorAssociationRequest.class);
    assertEquals(List.of("all"), request.getProfiles());
    assertEquals(List.of("all"), request.getPermissions());
    assertThrows(
        IllegalArgumentException.class,
        () -> Json.read("{\"permissions\":[1]}", RequestorAssociationRequest.class));
    assertThrows(
        IllegalArgumentException.class,
        () -> Json.read("{\"confirmNonAtomic\":1}", RequestorAssociationRequest.class));
    var profile = Json.read("{\"aliases\":[\"server\"]}", ProfileAssociationRequest.class);
    assertEquals(List.of("server"), profile.getAliases());
    profile.setAliases(List.of(" tls ", " server "));
    assertEquals("profile:server,tls", profile.encoded("profile"));
    profile.setAliases(List.of(" ser ver "));
    assertThrows(IllegalArgumentException.class, () -> profile.encoded("profile"));
    request.setProfiles(List.of(" server "));
    request.setPermissions(List.of(" enroll_cert "));
    var entry = request.entry("requestor");
    assertEquals(List.of("server"), entry.profiles());
    assertEquals(List.of("enroll_cert"), entry.permissions().toPermissionTexts());
  }
}
