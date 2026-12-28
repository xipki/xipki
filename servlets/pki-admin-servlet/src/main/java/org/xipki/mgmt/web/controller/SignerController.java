// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.entry.SignerEntry;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.dto.ApiResponse;
import org.xipki.mgmt.web.dto.EntityConfiguration;
import org.xipki.mgmt.web.dto.NameTypeConfDto;
import org.xipki.mgmt.web.service.CaKeyMaterialService;
import org.xipki.mgmt.web.service.CaManagementService;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * @author palos.chen@trustasia.com
 */
public class SignerController {

  private final CaManagementService service;

  public SignerController(CaManagementService service) {
    this.service = service;
  }

  public ApiResponse<List<NameTypeConfDto>> listSigners() throws CaMgmtException {
    Set<String> names = service.getCaManager().getSignerNames();
    List<NameTypeConfDto> list = new ArrayList<>();
    for (String name : names) {
      SignerEntry entry = service.getCaManager().getSigner(name);
      if (entry != null) {
        list.add(toDto(entry));
      }
    }
    return ApiResponse.ok(list);
  }

  public ApiResponse<NameTypeConfDto> getSigner(String name) throws CaMgmtException {
    SignerEntry entry = service.getCaManager().getSigner(name);
    if (entry == null) {
      throw new ApiException(404, "Resource not found");
    }
    return ApiResponse.ok(toDto(entry));
  }

  private static NameTypeConfDto toDto(SignerEntry entry) {
    NameTypeConfDto dto = new NameTypeConfDto();
    dto.setName(entry.name());
    dto.setType(entry.type());
    EntityConfiguration.read(dto, entry.conf(), false);
    dto.setFaulty(entry.isFaulty());
    dto.setBase64Cert(entry.base64Cert());
    return dto;
  }

  public ApiResponse<Void> addSigner(NameTypeConfDto request) throws CaMgmtException {
    requireOfferedType(request.requestType());
    SignerEntry entry = new SignerEntry(request.requestName(), request.requestType(),
        request.getConf(), certificate(request.getBase64Cert()));
    service.getCaManager().addSigner(entry);
    return ApiResponse.ok();
  }

  public ApiResponse<Void> updateSigner(String name, NameTypeConfDto request)
      throws CaMgmtException {
    requireOfferedType(request.requestType());
    String conf = EntityConfiguration.replacement(request);
    service.getCaManager().changeSigner(
        name, request.requestType(), conf, certificate(request.getBase64Cert()));
    return ApiResponse.ok();
  }

  /** JCEKS keystores hold only secret keys for HMAC signers; the PKI Admin does not offer them. */
  static void requireOfferedType(String type) {
    if ("jceks".equalsIgnoreCase(type)) {
      throw new ApiException(400, "Signer type jceks is not supported by the PKI Admin");
    }
  }

  /**
   * The certificate of the signer: X.509 or C509, PEM or Base64 of the binary encoding. It is
   * checked and sent as Base64 of the binary encoding; none (null or blank) is passed as it is.
   */
  static String certificate(String base64Cert) {
    if (base64Cert == null || base64Cert.isBlank()) {
      return base64Cert;
    }
    try {
      return CaKeyMaterialService.base64Certificate(base64Cert);
    } catch (IllegalArgumentException ex) {
      throw new ApiException(400, "Invalid signer certificate: an X.509 or C509 certificate is"
          + " required");
    }
  }

  public ApiResponse<Void> removeSigner(String name) throws CaMgmtException {
    service.getCaManager().removeSigner(name);
    return ApiResponse.ok();
  }
}
