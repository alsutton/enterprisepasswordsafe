/*
 * Copyright (c) 2001-2027 Al Sutton
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package com.enterprisepasswordsafe.ui.web.spring;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.boot.web.servlet.ServletContextInitializer;

import javax.servlet.FilterRegistration;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.ServletRegistration;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class EpsWebConfigurationTests {

    @Test
    public void bindsServletAndFilterSpecifications() {
        final Map<String, Object> values = new HashMap<>();
        values.put("eps.web.servlets[0].name", "Example");
        values.put("eps.web.servlets[0].class-name", "example.ExampleServlet");
        values.put("eps.web.servlets[0].mappings[0]", "/example");
        values.put("eps.web.servlets[0].init-parameters.jsp", "/example.jsp");
        values.put("eps.web.filters[0].name", "ExampleFilter");
        values.put("eps.web.filters[0].class-name", "example.ExampleFilter");
        values.put("eps.web.filters[0].order", "7");
        values.put("eps.web.filters[0].mappings[0]", "/*");

        final EpsWebProperties properties = new Binder(
                new MapConfigurationPropertySource(values))
                .bind("eps.web", Bindable.of(EpsWebProperties.class)).get();

        assertEquals(1, properties.getServlets().size());
        assertEquals("Example", properties.getServlets().get(0).getName());
        assertEquals("example.ExampleServlet",
                properties.getServlets().get(0).getClassName());
        assertEquals(List.of("/example"), properties.getServlets().get(0).getMappings());
        assertEquals("/example.jsp",
                properties.getServlets().get(0).getInitParameters().get("jsp"));
        assertEquals(7, properties.getFilters().get(0).getOrder());
        assertEquals(List.of("/*"), properties.getFilters().get(0).getMappings());
    }

    @Test
    public void registersMappingsInitParametersAndFilterOrder() throws Exception {
        final EpsWebProperties properties = new EpsWebProperties();
        final EpsWebProperties.ServletSpec servlet = new EpsWebProperties.ServletSpec();
        servlet.setName("Example");
        servlet.setClassName("example.ExampleServlet");
        servlet.setMappings(List.of("/one", "/two"));
        servlet.setInitParameters(Map.of("jsp", "/example.jsp"));
        properties.getServlets().add(servlet);

        final EpsWebProperties.FilterSpec second = filter("Second", 2);
        final EpsWebProperties.FilterSpec first = filter("First", 1);
        properties.getFilters().add(second);
        properties.getFilters().add(first);

        final ServletContext context = mock(ServletContext.class);
        final ServletRegistration.Dynamic servletRegistration =
                mock(ServletRegistration.Dynamic.class);
        when(context.addServlet("Example", "example.ExampleServlet"))
                .thenReturn(servletRegistration);
        when(servletRegistration.addMapping(anyString())).thenReturn(Collections.emptySet());
        when(servletRegistration.setInitParameter(anyString(), anyString())).thenReturn(true);
        when(context.addFilter("First", "example.FirstFilter"))
                .thenReturn(mock(FilterRegistration.Dynamic.class));
        when(context.addFilter("Second", "example.SecondFilter"))
                .thenReturn(mock(FilterRegistration.Dynamic.class));

        final ServletContextInitializer initializer =
                new EpsWebConfiguration().epsWebServletContextInitializer(properties);
        initializer.onStartup(context);

        verify(servletRegistration).addMapping("/one");
        verify(servletRegistration).addMapping("/two");
        verify(servletRegistration).setInitParameter("jsp", "/example.jsp");
        final var order = inOrder(context);
        order.verify(context).addFilter("First", "example.FirstFilter");
        order.verify(context).addFilter("Second", "example.SecondFilter");
    }

    @Test
    public void rejectsConflictingServletMappings() throws Exception {
        final EpsWebProperties properties = new EpsWebProperties();
        final EpsWebProperties.ServletSpec servlet = new EpsWebProperties.ServletSpec();
        servlet.setName("Example");
        servlet.setClassName("example.ExampleServlet");
        servlet.setMappings(List.of("/conflict"));
        properties.getServlets().add(servlet);

        final ServletContext context = mock(ServletContext.class);
        final ServletRegistration.Dynamic registration = mock(ServletRegistration.Dynamic.class);
        when(context.addServlet("Example", "example.ExampleServlet")).thenReturn(registration);
        when(registration.addMapping("/conflict")).thenReturn(Set.of("/conflict"));

        assertThrows(ServletException.class, () -> new EpsWebConfiguration()
                .epsWebServletContextInitializer(properties).onStartup(context));
    }

    private static EpsWebProperties.FilterSpec filter(final String name, final int order) {
        final EpsWebProperties.FilterSpec filter = new EpsWebProperties.FilterSpec();
        filter.setName(name);
        filter.setClassName("example." + name + "Filter");
        filter.setOrder(order);
        filter.setMappings(List.of("/*"));
        return filter;
    }
}
