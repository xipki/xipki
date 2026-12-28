// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

/**
 * Constants of CBOR ACME (draft-liao-acme-c509). The values TBD1 to TBD3 are the values
 * suggested in the draft until IANA has assigned them.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509Acme {

  private C509Acme() {
  }

  /** Media type of an ACME request CWT. */
  public static final String CT_CWT = "application/cwt";

  /** Media type of the CBOR ACME resources. */
  public static final String CT_ACME_CBOR = "application/acme+cbor";

  /** Media type of the Concise C509Problem Details (RFC 9290). */
  public static final String CT_PROBLEM = "application/concise-problem-details+cbor";

  /** Media type of the certificate chain. */
  public static final String CT_CERT_CHAIN = "application/cose-c509+cbor;usage=chain";

  /**
   * Media type of the certificate chain with properties (draft-liao-cose-c509-additions), e.g.
   * for Merkle Tree Certificates.
   */
  public static final String CT_CERT_CHAIN_WITH_PROPERTIES =
      "application/cose-c509-chain-with-properties+cbor";

  /** COSE header parameter alg. */
  public static final long HDR_ALG = 1;

  /** COSE header parameter kid. */
  public static final long HDR_KID = 4;

  /** COSE header parameter kccs (RFC 9528). */
  public static final long HDR_KCCS = 14;

  /** CWT claim aud. */
  public static final long CLAIM_AUD = 3;

  /** CWT claim cnf (RFC 8747). */
  public static final long CLAIM_CNF = 8;

  /** Confirmation method COSE_Key in the cnf claim. */
  public static final long CNF_COSE_KEY = 1;

  /** CWT claim acme_nonce (TBD1, suggested value). */
  public static final long CLAIM_ACME_NONCE = 22;

  /** CWT claim acme_payload (TBD2, suggested value). */
  public static final long CLAIM_ACME_PAYLOAD = 23;

  /** Concise C509Problem Details: title. */
  public static final long PROBLEM_TITLE = -1;

  /** Concise C509Problem Details: detail. */
  public static final long PROBLEM_DETAIL = -2;

  /** Concise C509Problem Details: instance. */
  public static final long PROBLEM_INSTANCE = -3;

  /** Concise C509Problem Details: response-code. */
  public static final long PROBLEM_RESPONSE_CODE = -4;

  /** Custom problem detail entry acme-error (TBD3, suggested value). */
  public static final long PROBLEM_ACME_ERROR = 23;

  /** The prefix of the ACME error types. */
  public static final String ERROR_PREFIX = "urn:ietf:params:acme:error:";

  // ---- status values ----
  public static final int STATUS_VALID = 0;
  public static final int STATUS_PENDING = 1;
  public static final int STATUS_READY = 2;
  public static final int STATUS_PROCESSING = 3;
  public static final int STATUS_INVALID = 4;
  public static final int STATUS_REVOKED = 5;
  public static final int STATUS_DEACTIVATED = 6;
  public static final int STATUS_EXPIRED = 7;

  private static final String[] STATUS_NAMES = {"valid", "pending", "ready", "processing",
      "invalid", "revoked", "deactivated", "expired"};

  /**
   * Returns the CBOR value of a status.
   *
   * @param name the status name as used in JSON ACME, e.g. "valid".
   * @return the status value.
   * @throws IllegalArgumentException if the status is unknown.
   */
  public static int statusCode(String name) {
    for (int i = 0; i < STATUS_NAMES.length; i++) {
      if (STATUS_NAMES[i].equals(name)) {
        return i;
      }
    }
    throw new IllegalArgumentException("unknown status " + name);
  }

  /**
   * Returns the name of a status.
   *
   * @param code the status value.
   * @return the status name as used in JSON ACME, e.g. "valid".
   * @throws IllegalArgumentException if the status is unknown.
   */
  public static String statusName(int code) {
    if (code < 0 || code >= STATUS_NAMES.length) {
      throw new IllegalArgumentException("unknown status " + code);
    }
    return STATUS_NAMES[code];
  }

}
