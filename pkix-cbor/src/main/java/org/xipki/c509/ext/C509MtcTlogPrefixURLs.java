// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.ext;

import org.xipki.c509.base.C509TextTree;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.util.ArrayList;
import java.util.List;

/**
 * The extension id-mtcTlogPrefixURLs (C2SP mtc-tlog) of the certificate of a Merkle Tree CA
 * (draft-liao-cose-c509-additions). It must not be critical.
 *
 * <pre>
 * MTCTlogPrefixURLs = [ + text ]
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public final class C509MtcTlogPrefixURLs extends C509ExtnValue {

  private final List<String> urls;

  /**
   * @param urls the CA prefix URLs, at least one, only ASCII characters.
   */
  public C509MtcTlogPrefixURLs(List<String> urls) {
    if (Args.notNull(urls, "urls").isEmpty()) {
      throw new IllegalArgumentException("urls must not be empty");
    }
    for (String url : urls) {
      if (!url.chars().allMatch(c -> c < 0x80)) {
        throw new IllegalArgumentException("URL contains non-ASCII characters: " + url);
      }
    }
    this.urls = List.copyOf(urls);
  }

  /** Returns the CA prefix URLs. */
  public List<String> urls() {
    return urls;
  }

  public static C509MtcTlogPrefixURLs read(CborDecoder in) throws CodecException {
    int size = in.readArrayLength();
    List<String> urls = new ArrayList<>();
    for (int i = 0; i < size; i++) {
      urls.add(in.readTextString());
    }
    try {
      return new C509MtcTlogPrefixURLs(urls);
    } catch (IllegalArgumentException ex) {
      throw new CodecException("invalid MTCTlogPrefixURLs: " + ex.getMessage(), ex);
    }
  }

  @Override
  protected void writeTo(CborEncoder out) throws CodecException {
    out.writeArrayStart(urls.size());
    for (String url : urls) {
      out.writeTextString(url);
    }
  }

  @Override
  protected void render(C509TextTree out) {
    out.lines(urls);
  }

  @Override
  public String label() {
    return "MTC Tiled Log Prefix URLs";
  }

}
