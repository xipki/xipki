// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import java.util.List;

/**
 * @author palos.chen@trustasia.com
 */
public record ImportCaRequest(String name, String certificate, List<String> certificateChain,
    Long nextCrlNo, CaConfigurationRequest config, CaKeyRequest key,
    Boolean acceptUnknownRevocation) {}
