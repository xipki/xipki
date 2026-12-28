// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * An ACME problem document encoded as Concise Problem Details (RFC 9290) with the custom
 * entry acme-error.
 *
 * @author Lijun Liao (xipki)
 */
public class C509Problem extends C509AcmeObject {

  private final String type;

  private final String detail;

  private String title;

  private String instance;

  private C509Identifier identifier;

  private List<C509Problem> subproblems;

  private List<Integer> algorithms;

  /**
   * Constructor.
   *
   * @param type the error type, e.g. urn:ietf:params:acme:error:badNonce.
   * @param detail the detail, may be null.
   */
  public C509Problem(String type, String detail) {
    this.type = type;
    this.detail = detail;
  }

  public String type() {
    return type;
  }

  public String detail() {
    return detail;
  }

  public String title() {
    return title;
  }

  public C509Problem setTitle(String title) {
    this.title = title;
    return this;
  }

  public String instance() {
    return instance;
  }

  public C509Problem setInstance(String instance) {
    this.instance = instance;
    return this;
  }

  public C509Identifier identifier() {
    return identifier;
  }

  public C509Problem setIdentifier(C509Identifier identifier) {
    this.identifier = identifier;
    return this;
  }

  public List<C509Problem> subproblems() {
    return subproblems;
  }

  public C509Problem setSubproblems(List<C509Problem> subproblems) {
    this.subproblems = subproblems;
    return this;
  }

  public List<Integer> algorithms() {
    return algorithms;
  }

  public C509Problem setAlgorithms(List<Integer> algorithms) {
    this.algorithms = algorithms;
    return this;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> acmeError = newMap();
    put(acmeError, 1, type);
    put(acmeError, 2, identifier);
    put(acmeError, 3, subproblems);
    if (algorithms != null) {
      List<Long> list = new ArrayList<>(algorithms.size());
      for (Integer i : algorithms) {
        list.add((long) i);
      }
      put(acmeError, 4, list);
    }

    Map<Long, Object> map = newMap();
    put(map, C509Acme.PROBLEM_TITLE, title);
    put(map, C509Acme.PROBLEM_DETAIL, detail);
    put(map, C509Acme.PROBLEM_INSTANCE, instance);
    map.put(C509Acme.PROBLEM_ACME_ERROR, acmeError);
    return map;
  }

  public static C509Problem parse(CborMap map) throws CodecException {
    CborMap acmeError = CoseUtil.getNnMap(map, C509Acme.PROBLEM_ACME_ERROR, "acme-error");
    C509Problem p = new C509Problem(CoseUtil.getNnText(acmeError, 1, "type"),
        CoseUtil.getText(map, C509Acme.PROBLEM_DETAIL, "detail"));
    p.setTitle(CoseUtil.getText(map, C509Acme.PROBLEM_TITLE, "title"));
    p.setInstance(CoseUtil.getText(map, C509Acme.PROBLEM_INSTANCE, "instance"));

    CborMap identifier = CoseUtil.getMap(acmeError, 2, "identifier");
    if (identifier != null) {
      p.setIdentifier(C509Identifier.parse(identifier));
    }

    List<CborMap> subs = getMaps(acmeError, 3, "subproblems");
    if (subs != null) {
      List<C509Problem> list = new ArrayList<>(subs.size());
      for (CborMap m : subs) {
        list.add(parse(m));
      }
      p.setSubproblems(list);
    }

    List<?> algs = CoseUtil.getList(acmeError, 4, "algorithms");
    if (algs != null) {
      List<Integer> list = new ArrayList<>(algs.size());
      for (Object o : algs) {
        if (!(o instanceof Long)) {
          throw new CodecException("algorithms contains non-integer");
        }
        list.add(((Long) o).intValue());
      }
      p.setAlgorithms(list);
    }
    return p;
  }

}
