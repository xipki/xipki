// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Copyright (c) 2026 trustasia-com. All rights reserved.

package org.xipki.mgmt.web.dto;

/**
 * Public certificate fields shown when configuring a signer or requestor.
 *
 * @author palos.chen@trustasia.com
 */
public record CertificateSummary(
    String base64, String subject, String issuer, String serial,
    String notBefore, String notAfter, String fingerprint) {}
