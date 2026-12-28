// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;

import java.util.ArrayList;
import java.util.List;

/**
 * X509Problem.
 *
 * @author Lijun Liao (xipki)
 */
public class X509Problem implements JsonEncodable {

  private final String type;

  private final String detail;

  private final List<X509Subproblem> subproblems;

  /** RFC 8555, Section 6.2: the supported "alg" values, for the error badSignatureAlgorithm. */
  private final List<String> algorithms;

  public X509Problem(String type, String detail, List<X509Subproblem> subproblems) {
    this(type, detail, subproblems, null);
  }

  public X509Problem(String type, String detail, List<X509Subproblem> subproblems,
                     List<String> algorithms) {
    this.type = type;
    this.detail = detail;
    this.subproblems = subproblems;
    this.algorithms = algorithms;
  }

  public List<String> algorithms() {
    return algorithms;
  }

  public String type() {
    return type;
  }

  public String detail() {
    return detail;
  }

  public List<X509Subproblem> subproblems() {
    return subproblems;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().put("type", type).put("detail", detail)
        .putEncodables("subproblems", subproblems).putStrings("algorithms", algorithms);
  }

  public static X509Problem parse(JsonMap json) throws CodecException {
    JsonList list = json.getList("subproblems");
    List<X509Subproblem> subproblems = null;
    if (list != null) {
      subproblems = new ArrayList<>(list.size());
      for (JsonMap v : list.toMapList()) {
        subproblems.add(X509Subproblem.parse(v));
      }
    }

    return new X509Problem(json.getString("type"), json.getString("detail"), subproblems,
        json.getStringList("algorithms"));
  }

}
