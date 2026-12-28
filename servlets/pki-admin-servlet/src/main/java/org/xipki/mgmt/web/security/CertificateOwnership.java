// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.security;

import org.xipki.codec.Base64;
import org.xipki.mgmt.web.core.Jdbc;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.security.AccessControl.CaIdentity;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * @author palos.chen@trustasia.com
 */
public class CertificateOwnership {
  private static final int PAGE_SIZE = 5;

  private static final class Entry implements Json.Data {
    private final String serial;
    private final Instant issuedAt;

    private Entry(String serial, Instant issuedAt) {
      this.serial = serial;
      this.issuedAt = issuedAt;
    }

    public String serial() {
      return serial;
    }

    public Instant issuedAt() {
      return issuedAt;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Entry)) {
        return false;
      }
      Entry other = (Entry) obj;
      return Objects.equals(serial, other.serial) && Objects.equals(issuedAt, other.issuedAt);
    }

    @Override
    public int hashCode() {
      return Objects.hash(serial, issuedAt);
    }

    @Override
    public String toString() {
      return "Entry[serial=" + serial + ", issuedAt=" + issuedAt + "]";
    }
  }

  public static final class Page implements Json.Data {
    private final List<String> serials;
    private final String nextCursor;

    public Page(List<String> serials, String nextCursor) {
      this.serials = serials;
      this.nextCursor = nextCursor;
    }

    public List<String> serials() {
      return serials;
    }

    public String nextCursor() {
      return nextCursor;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Page)) {
        return false;
      }
      Page other = (Page) obj;
      return Objects.equals(serials, other.serials) && Objects.equals(nextCursor, other.nextCursor);
    }

    @Override
    public int hashCode() {
      return Objects.hash(serials, nextCursor);
    }

    @Override
    public String toString() {
      return "Page[serials=" + serials + ", nextCursor=" + nextCursor + "]";
    }
  }

  private final Jdbc jdbc;

  public CertificateOwnership(Jdbc jdbc) {
    this.jdbc = jdbc;
  }

  public void record(CaIdentity ca, String serial, String profile) {
    jdbc.update(
        "INSERT INTO"
            + " web_certificate_owner(ca_name,ca_fingerprint,serial_number,user_id,profile_name)"
            + " VALUES (?,?,?,?,?)",
        ca.name(), ca.fingerprint(), serial, AccountService.principal().id(), profile);
  }

  public boolean owns(CaIdentity ca, String serial) {
    return jdbc.queryForObject(
            "SELECT COUNT(*) FROM web_certificate_owner WHERE ca_name=? AND ca_fingerprint=? AND"
                + " serial_number=? AND user_id=?",
            Integer.class, ca.name(), ca.fingerprint(), serial, AccountService.principal().id())
        == 1;
  }

  public List<String> serials(CaIdentity ca, int limit) {
    if (limit < 1 || limit > 1001) {
      throw new IllegalArgumentException("Invalid limit");
    }
    return jdbc.queryForList(jdbc.limit(
        "SELECT serial_number FROM web_certificate_owner WHERE ca_name=? AND ca_fingerprint=? AND"
            + " user_id=? ORDER BY issued_at DESC,serial_number", limit),
        String.class, ca.name(), ca.fingerprint(), AccountService.principal().id());
  }

  /** Returns the next page with at most {@code limit} serials, and not more than 5. */
  public Page page(CaIdentity ca, String cursor, int limit) {
    if (limit < 1) {
      throw new IllegalArgumentException("Invalid limit");
    }
    int pageSize = Math.min(PAGE_SIZE, limit);
    Entry after = decode(cursor);
    String sql = jdbc.limit(
        "SELECT serial_number,issued_at FROM web_certificate_owner WHERE ca_name=? AND"
            + " ca_fingerprint=? AND user_id=?"
            + (after == null ? "" : " AND (issued_at<? OR (issued_at=? AND serial_number>?))")
            + " ORDER BY issued_at DESC,serial_number", pageSize + 1);
    Object[] args =
        after == null
            ? new Object[] {ca.name(), ca.fingerprint(), AccountService.principal().id()}
            : new Object[] {
              ca.name(), ca.fingerprint(), AccountService.principal().id(),
              Timestamp.from(after.issuedAt()), Timestamp.from(after.issuedAt()), after.serial()
            };
    List<Entry> rows =
        jdbc.query(
            sql,
            (result, row) -> new Entry(result.getString(1), result.getTimestamp(2).toInstant()),
            args);
    boolean more = rows.size() > pageSize;
    int count = Math.min(rows.size(), pageSize);
    var serials = new ArrayList<String>(count);
    for (int i = 0; i < count; i++) {
      serials.add(rows.get(i).serial());
    }
    return new Page(serials, more ? encode(rows.get(count - 1)) : null);
  }

  private static String encode(Entry entry) {
    String value = entry.issuedAt().toEpochMilli() + ":" + entry.serial();
    return Base64.getUrlNoPaddingEncoder()
        .encodeToString(value.getBytes(StandardCharsets.US_ASCII));
  }

  private static Entry decode(String cursor) {
    if (cursor == null) {
      return null;
    }
    try {
      if (cursor.length() > 256) {
        throw new IllegalArgumentException();
      }
      String value = new String(
          Base64.decode(cursor, Base64.DecodeOption.BASE64URL_ONLY), StandardCharsets.US_ASCII);
      int colon = value.indexOf(':');
      if (colon < 1 || !value.substring(colon + 1).matches("[0-9a-f]{1,160}")) {
        throw new IllegalArgumentException();
      }
      return new Entry(
          value.substring(colon + 1),
          Instant.ofEpochMilli(Long.parseLong(value.substring(0, colon))));
    } catch (RuntimeException ex) {
      throw new IllegalArgumentException("Invalid certificate cursor", ex);
    }
  }
}
