// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.c509.registry.ConstCertificatePolicy;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.CertPolicyOIDs;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Certificate Policy ID.
 *
 * @author Lijun Liao (xipki)
 */
public class CertificatePolicyID extends AbstractID {

  private static final Map<String, CertificatePolicyID> typeMap = new HashMap<>();

  // 2.5.29.32.0, Any Policy
  public static final CertificatePolicyID any = initOf(
      ConstCertificatePolicy.anyPolicy, CertPolicyOIDs.id_anyPolicy, "any");

  // 2.23.140.1.2.1, Domain Validation (DV)
  public static final CertificatePolicyID domainValidated = initOf(
      ConstCertificatePolicy.domain_validated, CertPolicyOIDs.id_domain_validated,
      "DomainValidation");

  // 2.23.140.1.2.2, Organization Validation (OV)
  public static final CertificatePolicyID organizationValidated = initOf(
      ConstCertificatePolicy.organization_validated, CertPolicyOIDs.id_organization_validated,
      "OrganizationValidation");

  // 2.23.140.1.2.3, Individual Validation (IV)
  public static final CertificatePolicyID individualValidated = initOf(
      ConstCertificatePolicy.individual_validated, CertPolicyOIDs.id_individual_validated,
      "IndividualValidation");

  // 2.23.140.1.1, Extended Validation (EV)
  public static final CertificatePolicyID evGuidelines = initOf(
      ConstCertificatePolicy.ev_guidelines, CertPolicyOIDs.extended_validation,
      "ExtendedValidation");

  // For here the constants are still not defined in the spec
  // EN 319 411-2 (https://www.etsi.org/deliver/etsi_en/319400_319499/31941102/02.03.01_60/en_31941102v020301p.pdf)
  // 0.4.0.194112.1.0
  public static final CertificatePolicyID etsi_qcp_natural = initOf(
      null, CertPolicyOIDs.etsi_qcp_natural, "ETSI-qcp-natural");

  // 0.4.0.194112.1.1
  public static final CertificatePolicyID etsi_qcp_legal = initOf(
      null, CertPolicyOIDs.etsi_qcp_legal, "ETSI-qcp-legal");

  // 0.4.0.194112.1.2
  public static final CertificatePolicyID etsi_qcp_natural_qscd = initOf(
      null, CertPolicyOIDs.etsi_qcp_natural_qscd, "ETSI-qcp-natural-qscd");

  // 0.4.0.194112.1.3
  public static final CertificatePolicyID etsi_qcp_legal_qscd = initOf(
      null, CertPolicyOIDs.etsi_qcp_legal_qscd, "ETSI-qcp-legal-qscd");

  // 0.4.0.194112.1.4
  public static final CertificatePolicyID etsi_qcp_web = initOf(
      null, CertPolicyOIDs.etsi_qcp_web, "ETSI-qcp-web");

  // 0.4.0.19495.3.1
  public static final CertificatePolicyID etsi_qcp_web_psd2 = initOf(
      null, CertPolicyOIDs.etsi_qcp_web_psd2, "ETSI-qcp-web-psd2");

  // 1.3.6.1.5.5.7.14.2, Resource PKI (RPKI)
  public static final CertificatePolicyID ipAddrAsNumber = initOf(
      ConstCertificatePolicy.ipAddr_asNumber, CertPolicyOIDs.id_cp_ipAddr_asNumber,
      "id-cp-ipAddr-asNumber", "rpki-ipAddr-asNumber");

  // 1.3.6.1.5.5.7.14.3, Resource PKI (RPKI) (Alternative)
  public static final CertificatePolicyID ipAddrAsNumberV2 = initOf(
      ConstCertificatePolicy.ipAddr_asNumber_v2, CertPolicyOIDs.id_cp_ipAddr_asNumber_v2,
          "id-cp-ipAddr-asNumber-v2", "rpki-ipAddr-asNumber-v2");

  // Remote SIM Provisioning Roles

  // 2.23.146.1.2.1.0
  public static final CertificatePolicyID rspRole_ci = initOf(
      ConstCertificatePolicy.rspRole_ci, CertPolicyOIDs.id_rspRole_ci,
      "id-rspRole-ci", "rspRole-ci");

  // 2.23.146.1.2.1.1
  public static final CertificatePolicyID rspRole_euicc_v2 = initOf(
      ConstCertificatePolicy.rspRole_euicc_v2, CertPolicyOIDs.id_rspRole_euicc_v2,
      "id-rspRole-euicc-v2", "rspRole-euicc-v2");

  // 2.23.146.1.2.1.0.0.0.0.0
  public static final CertificatePolicyID rspRole_euicc = initOf(
      ConstCertificatePolicy.rspRole_euicc, CertPolicyOIDs.id_rspRole_euicc,
      "id-rspRole-euicc", "rspRole-euicc");

  // 2.23.146.1.2.1.2
  public static final CertificatePolicyID rspRole_eum_v2 = initOf(
      ConstCertificatePolicy.rspRole_eum_v2, CertPolicyOIDs.id_rspRole_eum_v2,
      "id-rspRole-eum-v2", "rspRole-eum-v2");

  // 2.23.146.1.2.1.0.0.0
  public static final CertificatePolicyID rspRole_eum = initOf(
      ConstCertificatePolicy.rspRole_eum, CertPolicyOIDs.id_rspRole_eum,
      "id-rspRole-eum", "rspRole-eum");

  // 2.23.146.1.2.1.3
  public static final CertificatePolicyID rspRole_dp_tls_v2 = initOf(
      ConstCertificatePolicy.rspRole_dp_tls_v2, CertPolicyOIDs.id_rspRole_dp_tls_v2,
      "id-rspRole-dp-tls-v2", "rspRole-dp-tls-v2");

  // 2.23.146.1.2.1.0.0.1.0
  public static final CertificatePolicyID rspRole_dp_tls = initOf(
      ConstCertificatePolicy.rspRole_dp_tls, CertPolicyOIDs.id_rspRole_dp_tls,
      "id-rspRole-dp-tls", "rspRole-dp-tls");

  // 2.23.146.1.2.1.4
  public static final CertificatePolicyID rspRole_dp_auth_v2 = initOf(
      ConstCertificatePolicy.rspRole_dp_auth_v2, CertPolicyOIDs.id_rspRole_dp_auth_v2,
      "id-rspRole-dp-auth-v2", "rspRole-dp-auth-v2");

  // 2.23.146.1.2.1.0.0.1.1
  public static final CertificatePolicyID rspRole_dp_auth = initOf(
      ConstCertificatePolicy.rspRole_dp_auth, CertPolicyOIDs.id_rspRole_dp_auth,
      "id-rspRole-dp-auth", "rspRole-dp-auth");

  // 2.23.146.1.2.1.5
  public static final CertificatePolicyID rspRole_dp_pb_v2 = initOf(
      ConstCertificatePolicy.rspRole_dp_pb_v2, CertPolicyOIDs.id_rspRole_dp_pb_v2,
      "id-rspRole-dp-pb-v2", "rspRole-dp-pb-v2");

  // 2.23.146.1.2.1.0.0.1.2
  public static final CertificatePolicyID rspRole_dp_pb = initOf(
      ConstCertificatePolicy.rspRole_dp_pb, CertPolicyOIDs.id_rspRole_dp_pb,
      "id-rspRole-dp-pb", "rspRole-dp-pb");

  // 2.23.146.1.2.1.6
  public static final CertificatePolicyID rspRole_ds_tls_v2 = initOf(
      ConstCertificatePolicy.rspRole_ds_tls_v2, CertPolicyOIDs.id_rspRole_ds_tls_v2,
      "id-rspRole-ds-tls-v2", "rspRole-ds-tls-v2");

  // 2.23.146.1.2.1.0.0.2.0
  public static final CertificatePolicyID rspRole_ds_tls = initOf(
      ConstCertificatePolicy.rspRole_ds_tls, CertPolicyOIDs.id_rspRole_ds_tls,
      "id-rspRole-ds-tls", "rspRole-ds-tls");

  // 2.23.146.1.2.1.7
  public static final CertificatePolicyID rspRole_ds_auth_v2 = initOf(
      ConstCertificatePolicy.rspRole_ds_auth_v2, CertPolicyOIDs.id_rspRole_ds_auth_v2,
      "id-rspRole-ds-auth-v2", "rspRole-ds-auth-v2");

  // 2.23.146.1.2.1.0.0.2.1
  public static final CertificatePolicyID rspRole_ds_auth = initOf(
      ConstCertificatePolicy.rspRole_ds_auth, CertPolicyOIDs.id_rspRole_ds_auth,
      "id-rspRole-ds-auth", "rspRole-ds-auth");

  private CertificatePolicyID(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static CertificatePolicyID initOf(Long id, Asn1Oid oid, String... aliases) {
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

    return addToMap(new CertificatePolicyID(new ExtendedId(oid, id), l), typeMap);
  }

  public static CertificatePolicyID ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    CertificatePolicyID attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new CertificatePolicyID(new ExtendedId(oid, null),
          Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static CertificatePolicyID ofId(long id) {
    CertificatePolicyID attr = typeMap.get(Long.toString(id));
    if (attr == null) {
      attr = new CertificatePolicyID(new ExtendedId(null, id),
          Collections.singletonList(Long.toString(id)));
    }
    return attr;
  }

  public static CertificatePolicyID ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    CertificatePolicyID id = ofIdOrName(typeMap, c14n);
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
      throw new RuntimeException("unknown CertificatePolicyID " + text);
    }
  }

}
