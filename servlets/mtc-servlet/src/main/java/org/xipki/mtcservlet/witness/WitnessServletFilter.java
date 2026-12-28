// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet.witness;

import jakarta.servlet.FilterConfig;
import org.xipki.servlet.ServletFilter;
import org.xipki.util.http.XiHttpFilter;

/**
 * Servlet filter of the simulated witnesses.
 *
 * @author Lijun Liao (xipki)
 */
public class WitnessServletFilter extends ServletFilter {

  @Override
  protected XiHttpFilter initFilter(FilterConfig filterConfig, String basedir)
      throws Exception {
    return new WitnessHttpFilter(basedir);
  }

}
