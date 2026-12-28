// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Abstract ID.
 *
 * @author Lijun Liao (xipki)
 */
public class AbstractID {

  private final ExtendedId id;

  private final String mainAlias;

  private final List<String> aliases;

  protected AbstractID(ExtendedId id, List<String> aliases) {
    Args.notEmpty(aliases, "aliases");

    this.id = Args.notNull(id, "id");
    this.mainAlias = aliases.get(0);

    List<String> c14nAliases = new ArrayList<>(aliases.size());
    for (String alias : aliases) {
      c14nAliases.add(canonicalizeAlias(alias));
    }

    this.aliases = Collections.unmodifiableList(c14nAliases);
  }

  protected static String canonicalizeAlias(String alias) {
    Args.notBlank(alias, "alias");
    try {
      Long.parseLong(alias);
      return alias;
    } catch (NumberFormatException e) {
    }

    return alias.toUpperCase(Locale.ROOT).replace("_", "")
        .replace(" ", "").replace("-", "");
  }

  public boolean matchOid(Asn1Oid id) {
    return id.equals(this.id.oid());
  }

  public boolean matchId(long id) {
    return this.id.hasLongId() && this.id.longId() == id;
  }

  public boolean matchId(int id) {
    return this.id.hasLongId() && this.id.longId() == (long) id;
  }

  public ExtendedId id() {
    return id;
  }

  public String textOid() {
    return id.text();
  }

  public List<String> aliases() {
    return aliases;
  }

  public String mainAlias() {
    return mainAlias;
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) return true;
    if (!(obj instanceof AbstractID)) return false;

    if (!getClass().getName().equals(obj.getClass().getName())) {
      return false;
    }

    return id.equals(((AbstractID) obj).id);
  }

  @Override
  public int hashCode() {
    return id.hashCode();
  }

  @Override
  public String toString() {
    return id.text() + " (" + mainAlias + ")";
  }

  public static List<String> toJsonStringList(List<? extends AbstractID> list) {
    List<String> ret = new ArrayList<>(list.size());
    for (AbstractID v : list) {
      ret.add(v.mainAlias);
    }
    return ret;
  }

  protected static <T extends AbstractID> T ofIdOrName(Map<String, T> typeMap, String oidOrName) {
    T attr = typeMap.get(oidOrName);
    if (attr != null) {
      return attr;
    }

    for (T m : typeMap.values()) {
      if (m.aliases().contains(oidOrName)) {
        return m;
      }
    }

    return null;
  }

  protected static <T extends AbstractID> T addToMap(T t, Map<String, T> m) {
    for (String a : t.aliases()) {
      if (m.containsKey(a)) {
        throw new IllegalArgumentException("duplicated alias " + a);
      }
      m.put(a, t);
    }
    return t;
  }

}
