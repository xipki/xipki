// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.port;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.StringUtil;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;

/**
 * Databases whose tables are exported and imported row by row, without conversion, by
 * {@link TablesDbExporter} and {@link TablesDbImporter}.
 *
 * @author Lijun Liao (xipki)
 */
enum PortDb {

  /**
   * The database of the Merkle Tree CAs. Not exported are MTC_TILE, which is computed from
   * MTC_ENTRY by the import, and MTC_LEASE, the state of a running CA.
   */
  MTC("mtc-db.json", false, List.of(
      new Table("MTC_LOG", false, List.of("ID"),
          "ID:I", "CA_TAID:S", "LOG_NO:I", "ACTIVE:I", "TREE_SIZE:L", "CP_TIME:L",
          "CP_HASH:S", "CP_SIG:S"),
      new Table("MTC_ENTRY", true, List.of("LOG_ID", "IDX"),
          "LOG_ID:I", "IDX:L", "ETYPE:I", "LHASH:S", "ENTRY:S"),
      new Table("MTC_PENDING", true, List.of("LOG_ID", "IDX"),
          "LOG_ID:I", "IDX:L", "SPKI:S", "PID:I", "RID:I", "TID:S"),
      new Table("MTC_SUBTREE", true, List.of("LOG_ID", "START2", "END2"),
          "LOG_ID:I", "START2:L", "END2:L", "HASH:S", "SIG:S", "COSIGS:S"),
      new Table("MTC_LANDMARK", true, List.of("LOG_ID", "LM_NO"),
          "LOG_ID:I", "LM_NO:I", "TREE_SIZE:L", "EXPIRY:L"))),

  /**
   * The database of the ACME gateway, for X.509 and for C509.
   */
  ACME("acme-db.json", true, List.of(
      new Table("ACCOUNT", false, List.of("ID"),
          "ID:L", "LUPDATE:L", "STATUS:I", "JWK_SHA256:S", "EAB_KID:S", "DATA:S"),
      // after ACCOUNT, because of the foreign key
      new Table("ORDER2", false, List.of("ID"),
          "ID:L", "LUPDATE:L", "ACCOUNT_ID:L", "STATUS:I", "EXPIRES:L", "CERT_NAFTER:L",
          "CERT_SHA256:S", "AUTHZS:S", "CERTREQ_META:S", "CSR:S", "CERT:S")));

  /** Version of the export format. */
  static final int EXPORT_VERSION = 1;

  /** Name of the entry in the ZIP files: one JSON array per line and row. */
  static final String ROWS_ENTRY = "rows.jsonl";

  /** Column types. */
  enum Type { INT, LONG, TEXT }

  /** A table, exported in the order of its primary key. */
  static final class Table {

    private final String name;

    private final boolean perLog;

    private final List<String> keys;

    private final String[] columns;

    private final Type[] types;

    private final int[] keyIndexes;

    /**
     * @param perLog whether the first key column is the log ID (MTC_LOG.ID): such a table is
     *        read log by log.
     * @param keys the columns of the primary key, all numeric.
     * @param columnDefs the columns, as name:type with the types I, L and S.
     */
    private Table(String name, boolean perLog, List<String> keys, String... columnDefs) {
      this.name = name;
      this.perLog = perLog;
      this.keys = keys;
      this.columns = new String[columnDefs.length];
      this.types = new Type[columnDefs.length];
      for (int i = 0; i < columnDefs.length; i++) {
        int idx = columnDefs[i].indexOf(':');
        columns[i] = columnDefs[i].substring(0, idx);
        char c = columnDefs[i].charAt(idx + 1);
        types[i] = c == 'I' ? Type.INT : c == 'L' ? Type.LONG : Type.TEXT;
      }

      this.keyIndexes = new int[keys.size()];
      for (int i = 0; i < keyIndexes.length; i++) {
        keyIndexes[i] = List.of(columns).indexOf(keys.get(i));
      }
    }

    String name() {
      return name;
    }

    boolean perLog() {
      return perLog;
    }

    List<String> keys() {
      return keys;
    }

    String columnList() {
      return String.join(",", columns);
    }

    int numColumns() {
      return columns.length;
    }

    Type type(int column) {
      return types[column];
    }

    /** Returns the primary key of the row. */
    long[] keyOf(Object[] row) {
      long[] key = new long[keyIndexes.length];
      for (int i = 0; i < key.length; i++) {
        key[i] = (Long) row[keyIndexes[i]];
      }
      return key;
    }

    String bundleFile(int bundle) {
      return name.toLowerCase() + "/" + String.format("%08d", bundle) + ".zip";
    }

  } // class Table

  /**
   * The progress of an export or import, saved in the process file.
   */
  static final class Progress {

    /** Index of the current table; the number of tables if all are finished. */
    int table;

    /** Number of rows and bundles of each table; at import only of the tables done so far. */
    final long[] rows;

    final int[] bundles;

    /** Import: number of rows already imported from the current bundle. */
    int rowsInBundle;

    /** Primary key of the last row of the current table, null if there is no one yet. */
    long[] lastKey;

    /** Export: fingerprint of the logs. Import: "true" if a new log shall be created. */
    String extra;

    Progress(int numTables) {
      this.rows = new long[numTables];
      this.bundles = new int[numTables];
    }

    static Progress load(File file, int numTables) throws CodecException {
      JsonMap json = JsonParser.parseMap(file.toPath(), false);
      Progress p = new Progress(numTables);
      p.table = json.getNnInt("table");
      List<Long> rowList = json.getNnLongList("rows");
      List<Long> bundleList = json.getNnLongList("bundles");
      if (rowList.size() != numTables || bundleList.size() != numTables
          || p.table < 0 || p.table > numTables) {
        throw new CodecException("invalid process file " + file.getPath());
      }

      for (int i = 0; i < numTables; i++) {
        p.rows[i] = rowList.get(i);
        p.bundles[i] = Math.toIntExact(bundleList.get(i));
      }
      p.rowsInBundle = json.getNnInt("rowsInBundle");
      List<Long> key = json.getLongList("lastKey");
      p.lastKey = key == null ? null : key.stream().mapToLong(Long::longValue).toArray();
      p.extra = json.getString("extra");
      return p;
    }

    void save(File file) throws IOException, CodecException {
      JsonMap json = new JsonMap().put("table", table).put("rows", rows).put("bundles", bundles)
          .put("rowsInBundle", rowsInBundle);
      if (lastKey != null) {
        json.put("lastKey", lastKey);
      }
      if (extra != null) {
        json.put("extra", extra);
      }

      // never leave a partly written file: it is needed to resume
      Path tmp = new File(file.getPath() + ".tmp").toPath();
      Files.write(tmp, StringUtil.toUtf8Bytes(JsonBuilder.toJson(json)));
      Files.move(tmp, file.toPath(), StandardCopyOption.REPLACE_EXISTING);
    }

    /** Continues with the next table. */
    void nextTable() {
      table++;
      rowsInBundle = 0;
      lastKey = null;
    }

  } // class Progress

  private final String filename;

  private final boolean withCertFormat;

  private final List<Table> tables;

  PortDb(String filename, boolean withCertFormat, List<Table> tables) {
    this.filename = filename;
    this.withCertFormat = withCertFormat;
    this.tables = tables;
  }

  /** Name of the main file of the export. */
  String filename() {
    return filename;
  }

  /** Whether DBSCHEMA has the certificate format (CERTFORMAT). */
  boolean withCertFormat() {
    return withCertFormat;
  }

  List<Table> tables() {
    return tables;
  }

  static String encodeRow(Object[] row) throws CodecException {
    JsonList list = new JsonList();
    for (Object v : row) {
      list.addObject(v);
    }
    return JsonBuilder.toJson(list);
  }

  static Object[] decodeRow(Table table, String line) throws CodecException {
    JsonList list = JsonParser.parseList(line, false);
    int n = table.numColumns();
    if (list.size() != n) {
      throw new CodecException("table " + table.name() + ": invalid number of columns "
          + list.size());
    }

    Object[] row = new Object[n];
    for (int i = 0; i < n; i++) {
      Object v = list.getAt(i);
      if (v != null && !(table.type(i) == Type.TEXT ? v instanceof String : v instanceof Long)) {
        throw new CodecException("table " + table.name() + ": invalid value in column " + i);
      }
      row[i] = v;
    }
    return row;
  }

}
