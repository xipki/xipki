// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import jakarta.servlet.MultipartConfigElement;
import jakarta.servlet.http.HttpServlet;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** HTTP container for integration tests.
 * @author palos.chen@trustasia.com
 */
final class TestContainer {

  static Tomcat server(int port, Path base, HttpServlet servlet) throws IOException {
    Files.createDirectories(base);
    Tomcat tomcat = new Tomcat();
    tomcat.setBaseDir(base.toString());
    tomcat.setPort(port);
    var connector = tomcat.getConnector();
    connector.setProperty("maxPostSize", Integer.toString(8 * 1024 * 1024));
    connector.setProperty("maxParameterCount", "1000");
    connector.setProperty("maxThreads", "64");
    connector.setProperty("connectionTimeout", "20000");
    Context context = tomcat.addContext("/pki-admin", base.toAbsolutePath().toString());
    context.setParentClassLoader(TestContainer.class.getClassLoader());
    // Tomcat may silently ignore parts beyond its limit; allow one excess part so
    // the servlet can reject the whole request instead of acting on truncated input.
    var wrapper = Tomcat.addServlet(context, "xipki-lite", servlet);
    wrapper.setMultipartConfigElement(
        new MultipartConfigElement(base.toString(), 2 * 1024 * 1024, 8 * 1024 * 1024, 1024 * 1024));
    connector.setProperty("maxPartCount", "17");
    connector.setProperty("maxPartHeaderSize", "1024");
    connector.setProperty("maxConnections", "256");
    context.addServletMappingDecoded("/*", "xipki-lite");
    return tomcat;
  }
}
