// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.xipki.asn1.crmf.CertReqMsg;
import org.xipki.asn1.crmf.CertRequest;
import org.xipki.asn1.crmf.POPOSigningKey;
import org.xipki.asn1.crmf.ProofOfPossession;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x500.AttributeTypeAndValue;
import org.xipki.asn1.x509.Attribute;
import org.xipki.c509.attr.C509KemPopNonce;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.kem.C509KemChall;
import org.xipki.c509.registry.ConstAttributeType;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.C509BytesSubjectPublicKeyInfo;
import org.xipki.codec.c509.C509ECSubjectPublicKeyInfo;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstPublicKeyAlgorithm;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AlgorithmOIDs;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.asn1.x509.id.XipkiOIDs;
import org.xipki.crypto.api.SecretWithEncap;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.auth.Requestor;
import org.xipki.pkix.kem.KemPop;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.HttpRespAuditException;
import org.xipki.util.http.HttpStatusCode;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * The KEM proof of possession of the EST, REST and CMP gateways: the KEM challenge (kemc), and
 * the verification of a certification request that refers to the key of the challenge and is
 * protected by a MAC instead of a signature.
 * <ul>
 *   <li>X.509 (PKCS#10): draft-ietf-ace-coap-est-oscore, key reference id-alg-kemKeyRef, nonce
 *   in id-cmc-senderNonce, MAC algorithm id-hmacWithSHA256/384/512.</li>
 *   <li>X.509 (CRMF, CMP): the same key reference in the CertTemplate, the nonce in the control
 *   id-cmc-senderNonce of the CertRequest, and the MAC over the DER-encoded CertRequest in a
 *   POPOSigningKey without poposkInput.</li>
 *   <li>C509: draft-liao-ace-est-c509, key reference kemKeyRef, nonce in the attribute
 *   KemPopNonce, MAC algorithm hmacWithSHA256/384/512.</li>
 * </ul>
 * Each combination of protocol (EST, REST, CMP) and format (X.509, C509) has its own handler
 * with its own {@link KemChallengeStore}. A challenge is in addition checked to be issued for the
 * format of the request.
 *
 * @author Lijun Liao (xipki)
 */
public class KemPopHandler {

  /** Request of kemc for X.509: DER-encoded SubjectPublicKeyInfo. */
  public static final String CT_pkix_spki = "application/pkix-spki";

  /** Response of kemc for X.509. */
  public static final String CT_kem_challenge = "application/kem-challenge+cbor";

  /** Request of kemc for C509: C509SubjectPublicKeyInfo. */
  public static final String CT_c509_pubkey = "application/cose-c509-pubkey+cbor";

  /** Response of kemc for C509. */
  public static final String CT_c509_kemchall = "application/c509-kemchall+cbor";

  private final KemChallengeStore store;

  public KemPopHandler(KemChallengeStore store) {
    this.store = Args.notNull(store, "store");
  }

  public KemChallengeStore store() {
    return store;
  }

  /** Content type of the kemc request. */
  public static String requestContentType(boolean c509) {
    return c509 ? CT_c509_pubkey : CT_pkix_spki;
  }

  /** Content type of the kemc response. */
  public static String responseContentType(boolean c509) {
    return c509 ? CT_c509_kemchall : CT_kem_challenge;
  }

  /**
   * Answers a kemc request: encapsulates a secret to the KEM or static DH public key of the
   * request and keeps the state for the following enrollment.
   *
   * @param c509 true for C509, false for X.509.
   * @param contentType the content type of the request.
   * @param request the request body, raw or base64-encoded.
   * @param requestor the authenticated requestor.
   * @param caName the CA name.
   * @param profile the certificate profile, or null if the CA chooses it.
   * @param event the audit event.
   * @return the encoded KEM challenge, see {@link #responseContentType(boolean)}.
   */
  public byte[] challenge(boolean c509, String contentType, byte[] request,
                          Requestor requestor, String caName, String profile, AuditEvent event)
      throws OperationException, HttpRespAuditException {
    if (!requestContentType(c509).equalsIgnoreCase(contentType)) {
      throw new HttpRespAuditException(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE,
          "unsupported media type " + contentType, AuditLevel.INFO, AuditStatus.FAILED);
    }

    // the challenge is used by a following enrollment or re-enrollment
    if (!requestor.isPermitted(Requestor.Permission.ENROLL_CERT)
        && !requestor.isPermitted(Requestor.Permission.REENROLL_CERT)) {
      throw new OperationException(ErrorCode.NOT_PERMITTED, "ENROLL_CERT is not allowed");
    }

    if (profile != null) {
      if (!requestor.isCertprofilePermitted(caName, profile)) {
        throw new OperationException(ErrorCode.NOT_PERMITTED,
            "certprofile " + profile + " is not allowed");
      }
    } else if (!requestor.isAllCertprofilesPermitted(caName)) {
      throw new OperationException(ErrorCode.NOT_PERMITTED,
          "certprofile is not specified, and not all certprofiles are allowed");
    }

    if (request == null || request.length == 0) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "no public key");
    }

    // HTTPS: the body may be base64-encoded (RFC 8951), as for the enrollment requests
    request = CertUtil.toRawEncoded(request);

    SubjectPublicKeyInfoVariant publicKey;
    KeySpec keySpec;
    boolean ecKey;
    String keyAlgText;

    if (c509) {
      C509SubjectPublicKeyInfo c509Key;
      try {
        c509Key = C509SubjectPublicKeyInfo.parse(request);
      } catch (CodecException | RuntimeException ex) {
        throw new OperationException(ErrorCode.BAD_REQUEST, "invalid C509SubjectPublicKeyInfo");
      }

      // keyId is the hash of the deterministic encoding
      if (!Arrays.equals(request, c509Key.getEncoded())) {
        throw new OperationException(ErrorCode.BAD_REQUEST,
            "C509SubjectPublicKeyInfo is not deterministically encoded");
      }

      int keyAlg = c509Key.algorithm();
      if (keyAlg == ConstPublicKeyAlgorithm.kemKeyRef
          || keyAlg == ConstPublicKeyAlgorithm.serverKeyGen) {
        throw new OperationException(ErrorCode.BAD_REQUEST, "not a public key");
      }

      try {
        keySpec = KeySpec.ofPublicKey(c509Key);
      } catch (RuntimeException ex) {
        keySpec = null;
      }
      publicKey = SubjectPublicKeyInfoVariant.ofC509(c509Key);
      ecKey = c509Key instanceof C509ECSubjectPublicKeyInfo;
      keyAlgText = ConstPublicKeyAlgorithm.describe(keyAlg);
    } else {
      SubjectPublicKeyInfo x509Key;
      try {
        x509Key = SubjectPublicKeyInfo.fromEncoded(request);
      } catch (CodecException | RuntimeException ex) {
        throw new OperationException(ErrorCode.BAD_REQUEST, "invalid SubjectPublicKeyInfo");
      }

      // keyId is the hash of the DER encoding
      if (!Arrays.equals(request, x509Key.getEncoded())) {
        throw new OperationException(ErrorCode.BAD_REQUEST,
            "SubjectPublicKeyInfo is not DER encoded");
      }

      Asn1Oid keyAlg = x509Key.getAlgorithm().getAlgorithm();
      if (XipkiOIDs.id_alg_kemKeyRef.equals(keyAlg)) {
        throw new OperationException(ErrorCode.BAD_REQUEST, "not a public key");
      }

      try {
        keySpec = KeySpec.ofPublicKey(x509Key);
      } catch (CodecException | RuntimeException ex) {
        keySpec = null;
      }
      publicKey = SubjectPublicKeyInfoVariant.ofX509(x509Key);
      ecKey = AlgorithmOIDs.id_ecPublicKey.equals(keyAlg);
      keyAlgText = keySpec != null ? keySpec.name() : keyAlg.getId();
    }

    event.addEventData("key_algorithm", keyAlgText);
    switch (KemPop.keyKind(keySpec, ecKey)) {
      case NOT_KEM:
        throw new OperationException(ErrorCode.BAD_REQUEST,
            "neither a KEM nor a static DH public key");
      case UNSUPPORTED:
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_IMPLEMENTED,
            "unsupported key algorithm " + keyAlgText, AuditLevel.INFO, AuditStatus.FAILED);
      default:
    }

    SecretWithEncap encap;
    try {
      encap = KemPop.encapsulate(keySpec, publicKey);
    } catch (XiSecurityException | RuntimeException ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, "invalid public key");
    }

    byte[] keyId = HashAlgo.SHA256.hash(request);
    event.addEventData("kem_key_id", Hex.encode(keyId));
    try {
      store.put(requestor.name(), keyId, request, publicKey, encap.encap(), encap.secret());
    } catch (KemChallengeStore.TooManyChallengesException ex) {
      throw new HttpRespAuditException(HttpStatusCode.SC_TOO_MANY_REQUESTS, ex.getMessage(),
          AuditLevel.INFO, AuditStatus.FAILED);
    } finally {
      // the store keeps its own copy of K
      Arrays.fill(encap.secret(), (byte) 0);
    }

    // the same CBOR structure for X.509 and C509
    return new C509KemChall(keyId, store.serverId(), encap.encap(),
        store.lifetime().getSeconds()).getEncoded();
  } // method challenge

  /** Whether the PKCS#10 request refers to the key of a KEM challenge. */
  public static boolean isKeyRef(X509CertificationRequest csr) {
    return XipkiOIDs.id_alg_kemKeyRef.equals(
        csr.getSubjectPKInfo().getAlgorithm().getAlgorithm());
  }

  /** Whether the public key of a CRMF CertTemplate refers to the key of a KEM challenge. */
  public static boolean isKeyRef(SubjectPublicKeyInfo publicKey) {
    return publicKey != null
        && XipkiOIDs.id_alg_kemKeyRef.equals(publicKey.getAlgorithm().getAlgorithm());
  }

  /** Whether the C509 request refers to the key of a KEM challenge. */
  public static boolean isKeyRef(C509CertificationRequest csr) {
    return csr.subjectPublicKey().algorithm() == ConstPublicKeyAlgorithm.kemKeyRef;
  }

  /** Whether the C509 request contains the attribute KemPopNonce. */
  public static boolean hasKemPopNonce(C509CertificationRequest csr) {
    return csr.body().attributes().firstValue(ConstAttributeType.kemPopNonce,
        C509KemPopNonce.class) != null;
  }

  /**
   * Verifies the KEM proof-of-possession of a PKCS#10 request with the key reference
   * id-alg-kemKeyRef (draft-ietf-ace-coap-est-oscore), and returns the KEM public key of the
   * challenge. The challenge is deleted, whether the verification succeeds or not.
   */
  public SubjectPublicKeyInfo verify(X509CertificationRequest csr, Requestor requestor,
                                     AuditEvent event) throws OperationException {
    SubjectPublicKeyInfo keyRef = csr.getSubjectPKInfo();
    byte[] keyId = keyRef.getSubjectPublicKey().getUnusedBits() == 0
        ? keyRef.subjectPublicKey() : null;
    if (keyId == null || keyId.length != KemPop.ID_LENGTH
        || keyRef.getAlgorithm().getParameters() != null) {
      throw new OperationException(ErrorCode.BAD_POP, "invalid keyId");
    }

    KemChallengeStore.State state = take(requestor, keyId, event);
    try {
      // the challenge must have been requested for a PKCS#10 certification request
      if (!state.publicKey().hasX509()) {
        throw new OperationException(ErrorCode.BAD_POP,
            "KEM challenge was not issued for an X.509 public key");
      }

      // PoP nonce: id-cmc-senderNonce with a single OCTET STRING of 32 bytes
      byte[] nonce = null;
      Attribute nonceAttr = csr.getFirstAttribute(AttributeOIDs.id_cmc_senderNonce);
      if (nonceAttr != null && nonceAttr.getAttrValues().size() == 1) {
        try {
          nonce = nonceAttr.getAttrValues().getOctetStringAt(0).getOctets();
        } catch (CodecException ex) {
          nonce = null;
        }
      }
      if (nonce == null || nonce.length != KemPop.ID_LENGTH) {
        throw new OperationException(ErrorCode.BAD_POP, "no valid KEM PoP nonce");
      }

      SignAlgo macAlg = KemPop.macAlgorithm(csr.getSignatureAlgorithm());
      if (macAlg == null) {
        throw new OperationException(ErrorCode.BAD_POP, "unsupported MAC algorithm "
            + csr.getSignatureAlgorithm().getAlgorithm().getId());
      }

      byte[] tag = csr.getSignature().getUnusedBits() == 0 ? csr.signature() : null;
      checkMac(state, macAlg, keyId, nonce, csr.getCertificationRequestInfo().getEncoded(), tag);
      return state.publicKey().x509();
    } finally {
      state.destroy();
    }
  } // method verify

  /**
   * Verifies the KEM proof-of-possession of a CRMF certificate request (CMP) whose CertTemplate
   * contains the key reference id-alg-kemKeyRef, and returns the KEM public key of the
   * challenge. The challenge is deleted, whether the verification succeeds or not.
   */
  public SubjectPublicKeyInfo verify(CertReqMsg reqMsg, Requestor requestor, AuditEvent event)
      throws OperationException {
    CertRequest certReq = reqMsg.getCertReq();
    SubjectPublicKeyInfo keyRef = certReq.getCertTemplate().getPublicKey();
    byte[] keyId = keyRef.getSubjectPublicKey().getUnusedBits() == 0
        ? keyRef.subjectPublicKey() : null;
    if (keyId == null || keyId.length != KemPop.ID_LENGTH
        || keyRef.getAlgorithm().getParameters() != null) {
      throw new OperationException(ErrorCode.BAD_POP, "invalid keyId");
    }

    // the MAC replaces the signature, over the CertRequest (no POPOSigningKeyInput)
    ProofOfPossession pop = reqMsg.getPop();
    POPOSigningKey popSk = (pop == null || pop.getTagNo() != ProofOfPossession.tag_signature)
        ? null : pop.getSignature();
    if (popSk == null || popSk.getPoposkInput() != null) {
      throw new OperationException(ErrorCode.BAD_POP, "no KEM PoP in POPOSigningKey");
    }

    KemChallengeStore.State state = take(requestor, keyId, event);
    try {
      if (!state.publicKey().hasX509()) {
        throw new OperationException(ErrorCode.BAD_POP,
            "KEM challenge was not issued for an X.509 public key");
      }

      // PoP nonce: the control id-cmc-senderNonce with an OCTET STRING of 32 bytes
      byte[] nonce = null;
      if (certReq.getControls() != null) {
        for (AttributeTypeAndValue atv : certReq.getControls()) {
          if (AttributeOIDs.id_cmc_senderNonce.equals(atv.getType())) {
            try {
              nonce = atv.getValue().asOctetString().getOctets();
            } catch (CodecException ex) {
              nonce = null;
            }
            break;
          }
        }
      }
      if (nonce == null || nonce.length != KemPop.ID_LENGTH) {
        throw new OperationException(ErrorCode.BAD_POP, "no valid KEM PoP nonce");
      }

      SignAlgo macAlg = KemPop.macAlgorithm(popSk.getAlgorithmIdentifier());
      if (macAlg == null) {
        throw new OperationException(ErrorCode.BAD_POP, "unsupported MAC algorithm "
            + popSk.getAlgorithmIdentifier().getAlgorithm().getId());
      }

      byte[] tag = popSk.getSignature().getUnusedBits() == 0 ? popSk.signature() : null;
      checkMac(state, macAlg, keyId, nonce, certReq.getEncoded(), tag);
      return state.publicKey().x509();
    } finally {
      state.destroy();
    }
  } // method verify

  /**
   * Verifies the KEM proof-of-possession of a C509 request with the key reference kemKeyRef
   * (draft-liao-ace-est-c509), and returns the KEM public key of the challenge. The
   * challenge is deleted, whether the verification succeeds or not.
   */
  public C509SubjectPublicKeyInfo verify(C509CertificationRequest csr, Requestor requestor,
                                         AuditEvent event) throws OperationException {
    C509SubjectPublicKeyInfo keyRef = csr.subjectPublicKey();
    byte[] keyId = keyRef instanceof C509BytesSubjectPublicKeyInfo
        ? ((C509BytesSubjectPublicKeyInfo) keyRef).publicKeyData() : null;
    if (keyId == null || keyId.length != KemPop.ID_LENGTH) {
      throw new OperationException(ErrorCode.BAD_POP, "invalid keyId");
    }

    KemChallengeStore.State state = take(requestor, keyId, event);
    try {
      // the challenge must have been requested for a C509 certification request
      if (!state.publicKey().hasC509()) {
        throw new OperationException(ErrorCode.BAD_POP,
            "KEM challenge was not issued for a C509 public key");
      }

      C509KemPopNonce nonce = csr.body().attributes().firstValue(ConstAttributeType.kemPopNonce,
          C509KemPopNonce.class);
      if (nonce == null) {
        throw new OperationException(ErrorCode.BAD_POP, "no KEM PoP nonce");
      }

      SignAlgo macAlg = KemPop.macAlgorithm(csr.signatureAlgorithm());
      if (macAlg == null || !(csr.signature() instanceof BytesSignatureValue)) {
        throw new OperationException(ErrorCode.BAD_POP, "unsupported MAC algorithm "
            + ConstSignatureAlgorithm.describe(csr.signatureAlgorithm()));
      }

      checkMac(state, macAlg, keyId, nonce.nonce(), csr.body().getEncoded(),
          ((BytesSignatureValue) csr.signature()).value());
      return state.publicKey().c509();
    } finally {
      state.destroy();
    }
  } // method verify

  private KemChallengeStore.State take(Requestor requestor, byte[] keyId, AuditEvent event)
      throws OperationException {
    event.addEventData("kem_key_id", Hex.encode(keyId));
    KemChallengeStore.State state = store.take(requestor.name(), keyId);
    if (state == null) {
      throw new OperationException(ErrorCode.BAD_POP, "no valid KEM challenge");
    }
    return state;
  }

  /** Compares the MAC of the request with the expected one in constant time. */
  private void checkMac(KemChallengeStore.State state, SignAlgo macAlg, byte[] keyId,
                        byte[] nonce, byte[] tbsRequest, byte[] tag)
      throws OperationException {
    byte[] macData = KemPop.macData(keyId, store.serverId(), nonce, state.encapsulation(),
        tbsRequest);
    byte[] key = state.secret();
    byte[] expected;
    try {
      expected = KemPop.mac(macAlg, key, macData);
    } catch (XiSecurityException ex) {
      throw new OperationException(ErrorCode.BAD_POP, "error computing the MAC");
    } finally {
      Arrays.fill(key, (byte) 0);
    }

    if (tag == null || !MessageDigest.isEqual(expected, tag)) {
      throw new OperationException(ErrorCode.BAD_POP, "invalid MAC");
    }
  }

}
