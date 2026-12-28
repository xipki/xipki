// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.x509.OIDs;

/**
 * Certificate Policy OIDs.
 *
 * @author Lijun Liao (xipki)
 */
public class CertPolicyOIDs {

  private CertPolicyOIDs() {
  }

  public static final Asn1Oid id_anyPolicy = OIDs.initOid("2.5.29.32.0", "Any Policy");

  public static final Asn1Oid id_domain_validated = OIDs.initOid(
      "2.23.140.1.2.1", "Domain Validation (DV)");

  public static final Asn1Oid id_organization_validated = OIDs.initOid(
      "2.23.140.1.2.2", "Organization Validation (OV)");

  public static final Asn1Oid id_individual_validated = OIDs.initOid(
      "2.23.140.1.2.3", "Individual Validation (IV)");

  public static final Asn1Oid extended_validation = OIDs.initOid(
      "2.23.140.1.1", "Extended Validation (EV)");

  public static final Asn1Oid etsi_qcp_natural = OIDs.initOid(
      "0.4.0.194112.1.0", "ETSI-qcp-natural");

  public static final Asn1Oid etsi_qcp_legal = OIDs.initOid(
      "0.4.0.194112.1.1", "ETSI-qcp-legal");

  public static final Asn1Oid etsi_qcp_natural_qscd = OIDs.initOid(
      "0.4.0.194112.1.2", "ETSI-qcp-natural-qscd");

  public static final Asn1Oid etsi_qcp_legal_qscd = OIDs.initOid(
      "0.4.0.194112.1.3", "ETSI-qcp-legal-qscd");

  public static final Asn1Oid etsi_qcp_web = OIDs.initOid(
      "0.4.0.194112.1.4", "ETSI-qcp-web");

  public static final Asn1Oid etsi_qcp_web_psd2 = OIDs.initOid(
      "0.4.0.19495.3.1", "ETSI-qcp-web-psd2");

  public static final Asn1Oid id_cp_ipAddr_asNumber = OIDs.initOid(
      "1.3.6.1.5.5.7.14.2", "id-cp-ipAddr-asNumber");

  public static final Asn1Oid id_cp_ipAddr_asNumber_v2 = OIDs.initOid(
      "1.3.6.1.5.5.7.14.3", "id-cp-ipAddr-asNumber-v2");

  /* Remote SIM Provisioning Role Certificate Issuer */
  public static final Asn1Oid id_rspRole_ci = OIDs.initOid(
      "2.23.146.1.2.1.0", "id-rspRole-ci");

  /* Remote SIM Provisioning Role eUICC */
  public static final Asn1Oid id_rspRole_euicc_v2 = OIDs.initOid(
      "2.23.146.1.2.1.1", "id-rspRole-euicc-v2");

  public static final Asn1Oid id_rspRole_euicc = OIDs.initOid(
      "2.23.146.1.2.1.0.0.0.0.0", "id-rspRole-euicc");

  /* Remote SIM Provisioning Role eUICC Manufacturer */
  public static final Asn1Oid id_rspRole_eum_v2 = OIDs.initOid(
      "2.23.146.1.2.1.2", "id-rspRole-eum-v2");

  public static final Asn1Oid id_rspRole_eum = OIDs.initOid(
      "2.23.146.1.2.1.0.0.0", "id-rspRole-eum");

  /* Remote SIM Provisioning Role SM-DP+ TLS */
  public static final Asn1Oid id_rspRole_dp_tls_v2 = OIDs.initOid(
      "2.23.146.1.2.1.3", "id-rspRole-dp-tls-v2");

  public static final Asn1Oid id_rspRole_dp_tls = OIDs.initOid(
      "2.23.146.1.2.1.0.0.1.0", "id-rspRole-dp-tls");

  /* Remote SIM Provisioning Role SM-DP+ Authentication */
  public static final Asn1Oid id_rspRole_dp_auth_v2 = OIDs.initOid(
      "2.23.146.1.2.1.4", "id-rspRole-dp-auth-v2");

  public static final Asn1Oid id_rspRole_dp_auth = OIDs.initOid(
      "2.23.146.1.2.1.0.0.1.1", "id-rspRole-dp-auth");

  /* Remote SIM Provisioning Role SM-DP+ Profile Binding */
  public static final Asn1Oid id_rspRole_dp_pb_v2 = OIDs.initOid(
      "2.23.146.1.2.1.5", "id-rspRole-dp-pb-v2");

  public static final Asn1Oid id_rspRole_dp_pb = OIDs.initOid(
      "2.23.146.1.2.1.0.0.1.2", "id-rspRole-dp-pb");

  /* Remote SIM Provisioning Role SM-DS TLS */
  public static final Asn1Oid id_rspRole_ds_tls_v2 = OIDs.initOid(
      "2.23.146.1.2.1.6", "id-rspRole-ds-tls-v2");

  public static final Asn1Oid id_rspRole_ds_tls = OIDs.initOid(
      "2.23.146.1.2.1.0.0.2.0", "id-rspRole-ds-tls");

  /* Remote SIM Provisioning Role SM-DS Authentication */
  public static final Asn1Oid id_rspRole_ds_auth_v2 = OIDs.initOid(
      "2.23.146.1.2.1.7", "id-rspRole-ds-auth-v2");

  public static final Asn1Oid id_rspRole_ds_auth = OIDs.initOid(
      "2.23.146.1.2.1.0.0.2.1", "id-rspRole-ds-auth");

}
