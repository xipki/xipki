// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtclog;

import jakarta.servlet.FilterConfig;
import org.xipki.servlet.ServletFilter;
import org.xipki.util.http.XiHttpFilter;

/**
 * Servlet filter of the public issuance logs.
 *
 * @author Lijun Liao (xipki)
 */
public class MtclogServletFilter extends ServletFilter {

  @Override
  protected XiHttpFilter initFilter(FilterConfig filterConfig, String basedir)
      throws Exception {
    return MtclogHttpFilter.ofConfFile(basedir);
  }

}
