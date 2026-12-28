// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.c509.registry.ConstExtendedKeyUsage;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.DiceOIDs;
import org.xipki.asn1.x509.id.KeyPurposeOIDs;
import org.xipki.asn1.x509.id.SpdmOIDs;
import org.xipki.asn1.x509.id.TcgOIDs;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Extended Key Usage ID.
 *
 * @author Lijun Liao (xipki)
 */
// Please reflect changes here to
// org.xipki.shell.Completers.ExtKeyusageCompleter
public class ExtendedKeyUsageID extends AbstractID {

  private static final Map<String, ExtendedKeyUsageID> typeMap = new HashMap<>();

  // 2.5.29.37.0, any Extended Key Usage, anyExtendedKeyUsage
  public static final ExtendedKeyUsageID any = initOf(
      ConstExtendedKeyUsage.anyExtendedKeyUsage, KeyPurposeOIDs.anyExtendedKeyUsage, "any");

  // 1.3.6.1.5.5.7.3.1, TLS Server authentication, id-kp-serverAuth
  public static final ExtendedKeyUsageID serverAuth = initOf(
      ConstExtendedKeyUsage.serverAuth, KeyPurposeOIDs.id_kp_serverAuth, "serverAuth");

  // 1.3.6.1.5.5.7.3.2, TLS Client Authentication, id-kp-clientAuth
  public static final ExtendedKeyUsageID clientAuth = initOf(
      ConstExtendedKeyUsage.clientAuth, KeyPurposeOIDs.id_kp_clientAuth, "clientAuth");

  // 1.3.6.1.5.5.7.3.3, Code Signing, id-kp-codeSigning
  public static final ExtendedKeyUsageID codeSigning = initOf(
      ConstExtendedKeyUsage.codeSigning, KeyPurposeOIDs.id_kp_codeSigning, "codeSigning");

  // 1.3.6.1.5.5.7.3.4, Email protection (S/MIME), id-kp-emailProtection
  public static final ExtendedKeyUsageID emailProtection = initOf(
      ConstExtendedKeyUsage.emailProtection, KeyPurposeOIDs.id_kp_emailProtection,
      "emailProtection");

  // 1.3.6.1.5.5.7.3.8, Time Stamping, id-kp-timeStamping, timestamping
  public static final ExtendedKeyUsageID timestamping = initOf(
      ConstExtendedKeyUsage.timeStamping, KeyPurposeOIDs.id_kp_timeStamping, "timestamping");

  // 1.3.6.1.5.5.7.3.9, OCSP Signing, id-kp-OCSPSigning
  public static final ExtendedKeyUsageID OCSPSigning = initOf(
      ConstExtendedKeyUsage.OCSPSigning, KeyPurposeOIDs.id_kp_OCSPSigning, "OCSPSigning");

  // 1.3.6.1.5.2.3.4, Kerberos PKINIT Client Auth, id-pkinit-KPClientAuth
  public static final ExtendedKeyUsageID pkinitKPClientAuth = initOf(
      ConstExtendedKeyUsage.pkinit_KPClientAuth, KeyPurposeOIDs.id_kp_kerberosClientAuthentication,
      "pkinitKPClientAuth");

  // 1.3.6.1.5.2.3.5, Kerberos PKINIT KDC, id-pkinit-KPKdc
  public static final ExtendedKeyUsageID pkinitKPKDC = initOf(
      ConstExtendedKeyUsage.pkinit_KPKdc, KeyPurposeOIDs.id_kp_kerberosKdc, "pkinitKPKDC");

  // 1.3.6.1.5.5.7.3.21, SSH Client, id-kp-secureShellClient
  public static final ExtendedKeyUsageID sshClient = initOf(
      ConstExtendedKeyUsage.secureShellClient, KeyPurposeOIDs.id_kp_sshClient, "sshClient");

  // 1.3.6.1.5.5.7.3.22, SSH Server, id-kp-secureShellServer
  public static final ExtendedKeyUsageID sshServer = initOf(
      ConstExtendedKeyUsage.secureShellServer, KeyPurposeOIDs.id_kp_sshServer, "sshServer");

  // 1.3.6.1.5.5.7.3.35, Bundle Security, id-kp-bundleSecurity
  public static final ExtendedKeyUsageID bundleSecurity = initOf(
      ConstExtendedKeyUsage.bundleSecurity, KeyPurposeOIDs.id_kp_bundleSecurity, "bundleSecurity");

  // 1.3.6.1.5.5.7.3.27, CMC Certification Authority, id-kp-cmcCA
  public static final ExtendedKeyUsageID cmcCA = initOf(
      ConstExtendedKeyUsage.cmcCA, KeyPurposeOIDs.id_kp_cmcCA, "cmcCA");

  // 1.3.6.1.5.5.7.3.28, CMC Registration Authority, id-kp-cmcRA
  public static final ExtendedKeyUsageID cmcRA = initOf(
      ConstExtendedKeyUsage.cmcRA, KeyPurposeOIDs.id_kp_cmcRA, "cmcRA");

  // 1.3.6.1.5.5.7.3.29, CMC Archive Server, id-kp-cmcArchive
  public static final ExtendedKeyUsageID cmcArchive = initOf(
      ConstExtendedKeyUsage.cmcArchive, KeyPurposeOIDs.id_kp_cmcArchive, "cmcArchive");

  // 1.3.6.1.5.5.7.3.32, CMC Key Generation Authority, id-kp-cmKGA
  public static final ExtendedKeyUsageID cmKGA = initOf(
      ConstExtendedKeyUsage.cmKGA, KeyPurposeOIDs.id_kp_cmKGA, "cmKGA");

  // 1.3.6.1.4.1.11129.2.4.4, Certificate Transparency, RFC 6962
  public static final ExtendedKeyUsageID certTransparency = initOf(
      null, KeyPurposeOIDs.id_kp_certificateTransparency, "certTransparency");

  public static final ExtendedKeyUsageID DMTF_eku_responder_auth = initOf(
      null, SpdmOIDs.id_DMTF_eku_responder_auth, "DMTF-eku-responder-auth");

  public static final ExtendedKeyUsageID DMTF_eku_requestor_auth = initOf(
      null, SpdmOIDs.id_DMTF_eku_requestor_auth, "DMTF-eku-requestor-auth");

  public static final ExtendedKeyUsageID tcg_dice_kp_identityInit = initOf(
      null, DiceOIDs.tcg_dice_kp_identityInit, "tcg-dice-kp-identityInit");

  public static final ExtendedKeyUsageID tcg_dice_kp_identityLoc = initOf(
      null, DiceOIDs.tcg_dice_kp_identityLoc, "tcg-dice-kp-identityLoc");

  public static final ExtendedKeyUsageID tcg_dice_kp_attestInit = initOf(
      null, DiceOIDs.tcg_dice_kp_attestInit, "tcg-dice-kp-attestInit");

  public static final ExtendedKeyUsageID tcg_dice_kp_attestLoc = initOf(
      null, DiceOIDs.tcg_dice_kp_attestLoc, "tcg-dice-kp-attestLoc");

  public static final ExtendedKeyUsageID tcg_dice_kp_assertInit = initOf(
      null, DiceOIDs.tcg_dice_kp_assertInit, "tcg-dice-kp-assertInit");

  public static final ExtendedKeyUsageID tcg_dice_kp_assertLoc = initOf(
      null, DiceOIDs.tcg_dice_kp_assertLoc, "tcg-dice-kp-assertLoc");

  public static final ExtendedKeyUsageID tcg_dice_kp_eca = initOf(
      null, DiceOIDs.tcg_dice_kp_eca, "tcg-dice-kp-eca");

  public static final ExtendedKeyUsageID tcg_kp_PlatformAttributeCertificate = initOf(
      null, TcgOIDs.tcg_kp_PlatformAttributeCertificate, "tcg-kp-PlatformAttributeCertificate");

  public static final ExtendedKeyUsageID tcg_kp_PlatformKeyCertificate = initOf(
      null, TcgOIDs.tcg_kp_PlatformKeyCertificate, "tcg-kp-PlatformKeyCertificate");

  public static final ExtendedKeyUsageID tcg_kp_DeltaPlatformAttributeCertificate = initOf(
      null, TcgOIDs.tcg_kp_DeltaPlatformAttributeCertificate,
      "tcg-kp-DeltaPlatformAttributeCertificate");

  public static final ExtendedKeyUsageID tcg_kp_DeltaPlatformKeyCertificate = initOf(
      null, TcgOIDs.tcg_kp_DeltaPlatformKeyCertificate, "tcg-kp-DeltaPlatformKeyCertificate");

  public static final ExtendedKeyUsageID tcg_kp_AdditionalPlatformAttributeCertificate = initOf(
      null, TcgOIDs.tcg_kp_AdditionalPlatformAttributeCertificate,
      "tcg-kp-AdditionalPlatformAttributeCertificate");

  public static final ExtendedKeyUsageID tcg_kp_AdditionalPlatformKeyCertificate = initOf(
      null, TcgOIDs.tcg_kp_AdditionalPlatformKeyCertificate,
      "tcg-kp-AdditionalPlatformKeyCertificate");

  private ExtendedKeyUsageID(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static ExtendedKeyUsageID initOf(Long id, Asn1Oid oid, String... aliases) {
    if (id == null && oid == null) {
      throw new IllegalArgumentException("id and oid must not be both null");
    }

    List<String> l = new ArrayList<>();
    if (aliases != null) {
      l.addAll(Arrays.asList(aliases));
    }

    if (id != null) {
      l.add(Long.toString(id));
    }

    if (oid != null) {
      l.add(oid.getId());
    }

    return addToMap(new ExtendedKeyUsageID(new ExtendedId(oid, id), l), typeMap);
  }

  public static ExtendedKeyUsageID ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    ExtendedKeyUsageID attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new ExtendedKeyUsageID(new ExtendedId(oid, null),
          Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static ExtendedKeyUsageID ofId(long id) {
    ExtendedKeyUsageID attr = typeMap.get(Long.toString(id));
    if (attr == null) {
      attr = new ExtendedKeyUsageID(new ExtendedId(null, id),
          Collections.singletonList(Long.toString(id)));
    }
    return attr;
  }

  public static ExtendedKeyUsageID ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    ExtendedKeyUsageID id = ofIdOrName(typeMap, c14n);
    if (id != null) {
      return id;
    }

    try {
      if (text.contains(".")) {
        return ofOid(new Asn1Oid(c14n));
      } else {
        return ofId(Long.parseLong(c14n));
      }
    } catch (RuntimeException e) {
      throw new RuntimeException("unknown ExtendedKeyUsageID " + text);
    }
  }

}
