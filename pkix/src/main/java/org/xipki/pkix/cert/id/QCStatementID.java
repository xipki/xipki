// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.QCStatementOIDs;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * QCStatement ID.
 *
 * @author Lijun Liao (xipki)
 */
public class QCStatementID extends AbstractID {

  private static final Map<String, QCStatementID> typeMap = new HashMap<>();

  public static final QCStatementID QCStatementV1 = initOf(
      null, QCStatementOIDs.id_qcs_pkixQCSyntax_v1, "QCStatement1", "QCStatementV1");

  public static final QCStatementID QCStatementV2 = initOf(
      null, QCStatementOIDs.id_qcs_pkixQCSyntax_v2, "QCStatement2", "QCStatementV2");

  public static final QCStatementID etsi_qcs_QcCompliance = initOf(
      null, QCStatementOIDs.id_etsi_qcs_QcCompliance, "QcCompliance", "etsi-qcs-QcCompliance");

  public static final QCStatementID etsi_qcs_QcLimitValue = initOf(
      null, QCStatementOIDs.id_etsi_qcs_QcLimitValue, "QcLimitValue", "etsi-qcs-QcLimitValue");

  public static final QCStatementID etsi_qcs_QcRetentionPeriod = initOf(
      null, QCStatementOIDs.id_etsi_qcs_QcRetentionPeriod,
      "QcRetentionPeriod", "etsi-qcs-QcRetentionPeriod");

  public static final QCStatementID etsi_qcs_QcSSCD = initOf(
      null, QCStatementOIDs.id_etsi_qcs_QcSSCD, "QcSSCD", "etsi-qcs-QcSSCD");

  public static final QCStatementID etsi_qcs_QcPDS = initOf(
      null, QCStatementOIDs.id_etsi_qcs_QcPDS, "QcPDS", "etsi-qcs-QcPDS");

  public static final QCStatementID etsi_qcs_QcType = initOf(
      null, QCStatementOIDs.id_etsi_qcs_QcType, "QcType", "etsi-qcs-QcType");

  public static final QCStatementID etsi_qcs_QcCClegislation = initOf(
      null, QCStatementOIDs.id_etsi_qcs_QcCClegislation,
      "QcCClegislation", "etsi-qcs-QcCClegislation");

  public static final QCStatementID etsi_psd2_qcStatement = initOf(
      null, QCStatementOIDs.id_etsi_psd2_qcStatement,
      "psd2-qcStatement", "etsi-psd2-qcStatement");

  public static final QCStatementID etsi_qcs_QcPSB = initOf(
      null, QCStatementOIDs.id_etsi_qcs_QcPSB, "QcPSB", "etsi-qcs-QcPSB");

  private QCStatementID(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static QCStatementID initOf(Long id, Asn1Oid oid, String... aliases) {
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

    return addToMap(new QCStatementID(new ExtendedId(oid, id), l), typeMap);
  }

  public static QCStatementID ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    QCStatementID attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new QCStatementID(new ExtendedId(oid, null),
          Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static QCStatementID ofId(long id) {
    QCStatementID attr = typeMap.get(Long.toString(id));
    if (attr == null) {
      attr = new QCStatementID(new ExtendedId(null, id),
          Collections.singletonList(Long.toString(id)));
    }
    return attr;
  }

  public static QCStatementID ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    QCStatementID id = ofIdOrName(typeMap, c14n);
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
      throw new RuntimeException("unknown QCStatementID " + text);
    }
  }

}
