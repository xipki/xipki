// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * Settings of the PKI Admin, read from the configuration file {@link #FILE}, or supplied (tests).
 * Relative file settings are resolved against the base directory, see {@link #getPath}.
 *
 * @author palos.chen@trustasia.com
 */
public final class Config {

  /** The configuration file of the PKI Admin, relative to the base directory. */
  public static final String FILE = "etc/pki-admin/pki-admin.json";

  private final Map<String, String> values;

  private final Path basedir;

  public Config(Map<String, String> values) {
    this(values, null);
  }

  private Config(Map<String, String> values, Path basedir) {
    this.values = Map.copyOf(values);
    this.basedir = basedir;
  }

  /**
   * Reads the configuration file {@link #FILE}.
   * @param basedir the base directory (servlet context parameter {@code xipki.basedir}).
   * @return the settings.
   * @throws IOException if the file cannot be read or is invalid.
   */
  public static Config load(String basedir) throws IOException {
    Path base = Path.of(basedir);
    Path file = base.resolve(FILE);
    JsonMap json;
    try {
      json = JsonParser.parseMap(file, true);
    } catch (CodecException ex) {
      throw new IOException("Invalid configuration file " + file, ex);
    }
    var values = new HashMap<String, String>();
    for (String key : json.getKeys()) {
      Object value = json.getObject(key);
      if (value instanceof String || value instanceof Boolean || value instanceof Number) {
        values.put(key, value.toString());
      } else if (value != null) {
        throw new IOException("Unsupported value of " + key + " in " + file);
      }
    }
    return new Config(values, base);
  }

  public String getProperty(String key) {
    return values.get(key);
  }

  public String getProperty(String key, String fallback) {
    String value = getProperty(key);
    return value == null ? fallback : value;
  }

  /**
   * Returns a file or directory setting; a relative path is resolved against the base directory.
   * @param key the setting.
   * @param fallback the value used when the setting is absent.
   * @return the path, or {@code fallback} resolved likewise; blank values stay unchanged.
   */
  public String getPath(String key, String fallback) {
    String value = getProperty(key, fallback);
    if (value == null || value.isBlank() || basedir == null) {
      return value;
    }
    Path path = Path.of(value.trim());
    return path.isAbsolute() ? value : basedir.resolve(path).toString();
  }

  public String getPath(String key) {
    return getPath(key, null);
  }

  public <T> T getProperty(String key, Class<T> type, T fallback) {
    String value = getProperty(key);
    if (value == null) {
      return fallback;
    }
    Object parsed;
    if (type == String.class) {
      parsed = value;
    } else if (type == Integer.class) {
      parsed = Integer.valueOf(value);
    } else if (type == Long.class) {
      parsed = Long.valueOf(value);
    } else if (type == Boolean.class
        && (value.equalsIgnoreCase("true") || value.equalsIgnoreCase("false"))) {
      parsed = Boolean.valueOf(value);
    } else {
      throw new IllegalArgumentException("Unsupported setting: " + key);
    }
    return type.cast(parsed);
  }
}
