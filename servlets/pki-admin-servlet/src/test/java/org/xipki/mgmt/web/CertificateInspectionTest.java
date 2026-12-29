// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Copyright (c) 2026 trustasia-com. All rights reserved.

package org.xipki.mgmt.web;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.mgmt.web.ca.CaManagerTestProxy;
import org.xipki.mgmt.web.controller.CertController;
import org.xipki.mgmt.web.controller.RequestorController;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.dto.CertRequests.Inspection;
import org.xipki.mgmt.web.dto.NameTypeConfDto;
import org.xipki.mgmt.web.security.ManagementApiPolicy;
import org.xipki.mgmt.web.security.RoleBinding;
import org.xipki.mgmt.web.security.RoleDefinition;
import org.xipki.mgmt.web.security.WebPrincipal;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.util.misc.NameId;

import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author palos.chen@trustasia.com
 */
class CertificateInspectionTest {
  private final CertController controller = new CertController(null, null, null);

  @Test
  void previewsOneCertificateWithoutRequiringAnIssuerOrCurrentValidity() throws Exception {
    var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    var start = Instant.parse("2020-01-01T00:00:00Z");
    var end = Instant.parse("2021-01-01T00:00:00Z");
    var cert = TestCertificates.issue(key.getPublic(), key.getPrivate(), "CN=Signer", "CN=Issuer",
        BigInteger.TEN, start, end, List.of());
    byte[] der = cert.getEncoded();
    var base64 = Base64.getEncoder().encodeToString(der);
    var request = Json.read(Json.write(Map.of("certificate", base64)), Inspection.class);
    var summary = controller.inspectCertificate(request).getData();
    String fingerprint = HashAlgo.SHA256.hexHash(der);
    assertEquals(Map.of("base64", base64, "subject", "CN=Signer", "issuer", "CN=Issuer",
        "serial", "a", "notBefore", start.toString(), "notAfter", end.toString(),
        "fingerprint", fingerprint), Json.read(Json.write(summary), Map.class));

    byte[] chain = Arrays.copyOf(der, 2 * der.length);
    System.arraycopy(der, 0, chain, der.length, der.length);
    assertThrows(IllegalArgumentException.class, () -> controller.inspectCertificate(
        new Inspection(Base64.getEncoder().encodeToString(chain))));
  }

  @Test
  void rejectsMissingInvalidAndOversizedInput() {
    for (String input : Arrays.asList(null, "", " ", "?", "YmFk", "A".repeat(128 * 1024 + 1))) {
      assertThrows(IllegalArgumentException.class,
          () -> controller.inspectCertificate(new Inspection(input)));
    }
    assertThrows(IllegalArgumentException.class,
        () -> Json.read("{\"certificate\":\"\",\"unknown\":true}", Inspection.class));
  }

  @Test
  void validatesCertificateRequestorWritesAndHidesInvalidStoredMaterial() throws Exception {
    var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    var start = Instant.parse("2020-01-01T00:00:00Z");
    var cert = TestCertificates.issue(key.getPublic(), key.getPrivate(), "CN=Client", "CN=Issuer",
        BigInteger.ONE, start, start.plusSeconds(3600), List.of());
    byte[] der = cert.getEncoded();
    String compact = Base64.getEncoder().encodeToString(der);
    String wrapped = Base64.getMimeEncoder(64, "\r\n".getBytes(StandardCharsets.US_ASCII))
        .encodeToString(der);
    String pem = "-----BEGIN CERTIFICATE-----\n" + wrapped + "\n-----END CERTIFICATE-----";
    var entries = new LinkedHashMap<String, RequestorEntry>();
    var manager = CaManagerTestProxy.create((method, args) -> {
      switch (method.getName()) {
        case "getRequestorNames":
          return entries.keySet();
        case "getRequestor":
          return entries.get(args[0]);
        case "addRequestor":
          var entry = (RequestorEntry) args[0];
          return entries.put(entry.ident().name(), entry);
        case "changeRequestor":
          var name = (String) args[0];
          return entries.put(name, new RequestorEntry(
              entries.get(name).ident(), (String) args[1], (String) args[2]));
        default:
          throw new UnsupportedOperationException(method.getName());
      }
    });
    var requestors = new RequestorController(new CaManagementService(manager), null);
    var request = new NameTypeConfDto();
    request.setName("client");
    request.setType("cert");
    request.setConf(Base64.getEncoder().encodeToString(key.getPrivate().getEncoded()));
    assertThrows(ApiException.class, () -> requestors.addRequestor(request));
    assertTrue(entries.isEmpty());
    request.setConf(wrapped);
    requestors.addRequestor(request);
    assertEquals(compact, entries.get("client").conf());

    request.setType(null);
    request.setConf(pem);
    requestors.updateRequestor("client", request);
    assertEquals(compact, requestors.getRequestor("client").getData().getConf());
    request.setConf(pem + "\n" + pem);
    assertThrows(ApiException.class,
        () -> requestors.updateRequestor("client", request));
    request.setConf(null);
    requestors.updateRequestor("client", request);
    assertEquals(compact, entries.get("client").conf());
    request.setReplaceConf(true);
    request.setConf("YmFk");
    assertThrows(ApiException.class,
        () -> requestors.updateRequestor("client", request));
    request.setConf(compact);
    requestors.updateRequestor("client", request);
    assertEquals(compact, entries.get("client").conf());

    entries.put("legacy", new RequestorEntry(new NameId(2, "legacy"), "cert", "YmFk"));
    var hidden = requestors.getRequestor("legacy").getData();
    assertTrue(hidden.isFaulty());
    assertTrue(hidden.isConfHidden());
    assertNull(hidden.getConf());
    var list = requestors.listRequestors().getData();
    assertEquals(compact, list.get(0).getConf());
    assertNull(list.get(1).getConf());
  }

  @Test
  void previewRequiresSignerOrRequestorAccess() {
    var request = (HttpServletRequest) Proxy.newProxyInstance(
        getClass().getClassLoader(), new Class<?>[] {HttpServletRequest.class},
        (proxy, method, args) -> {
          switch (method.getName()) {
            case "getMethod":
              return "POST";
            case "getContextPath":
              return "/pki-admin";
            case "getRequestURI":
              return "/pki-admin/api/configuration/certificate";
            default:
              throw new UnsupportedOperationException(method.getName());
          }
        });
    assertFalse(ManagementApiPolicy.authorized(request, null));
    assertFalse(ManagementApiPolicy.authorized(request, principal("AUDIT_READ")));
    for (String resource : List.of("REQUESTOR", "SIGNER")) {
      for (String action : List.of("READ", "CREATE", "UPDATE")) {
        assertTrue(ManagementApiPolicy.authorized(request, principal(resource + "_" + action)));
      }
    }
  }

  private static WebPrincipal principal(String permission) {
    var role = new RoleDefinition("OPERATOR", "Operator", "", "PLATFORM",
        false, true, false, 1, Set.of(permission));
    var binding = new RoleBinding(role.name(), role.scope(), null, null, false, List.of(), role);
    return new WebPrincipal(1, "operator", "", true, null, 1, false, List.of(binding));
  }
}
