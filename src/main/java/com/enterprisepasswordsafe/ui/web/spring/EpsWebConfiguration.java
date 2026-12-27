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

import org.springframework.boot.web.servlet.ServletContextInitializer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.servlet.DispatcherType;
import javax.servlet.FilterRegistration;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.ServletRegistration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;

/** Registers property-driven servlet and filter specifications with the container. */
@Configuration(proxyBeanMethods = false)
public class EpsWebConfiguration {

    @Bean
    public ServletContextInitializer epsWebServletContextInitializer(
            final EpsWebProperties properties) {
        return servletContext -> register(servletContext, properties);
    }

    private static void register(final ServletContext servletContext,
            final EpsWebProperties properties) throws ServletException {
        for (final EpsWebProperties.ServletSpec servlet : properties.getServlets()) {
            registerServlet(servletContext, servlet);
        }

        final List<EpsWebProperties.FilterSpec> filters =
                new ArrayList<>(properties.getFilters());
        filters.sort(Comparator.comparingInt(EpsWebProperties.FilterSpec::getOrder));
        for (final EpsWebProperties.FilterSpec filter : filters) {
            registerFilter(servletContext, filter);
        }
    }

    private static void registerServlet(final ServletContext servletContext,
            final EpsWebProperties.ServletSpec servlet) throws ServletException {
        final ServletRegistration.Dynamic registration = servletContext.addServlet(
                servlet.getName(), servlet.getClassName());
        if (registration == null) {
            throw new ServletException("Duplicate servlet registration: " + servlet.getName());
        }
        for (final String mapping : servlet.getMappings()) {
            if (!registration.addMapping(mapping).isEmpty()) {
                throw new ServletException("Conflicting servlet mapping: " + mapping);
            }
        }
        setInitParameters(registration::setInitParameter, servlet.getInitParameters());
    }

    private static void registerFilter(final ServletContext servletContext,
            final EpsWebProperties.FilterSpec filter) throws ServletException {
        final FilterRegistration.Dynamic registration = servletContext.addFilter(
                filter.getName(), filter.getClassName());
        if (registration == null) {
            throw new ServletException("Duplicate filter registration: " + filter.getName());
        }
        for (final String mapping : filter.getMappings()) {
            registration.addMappingForUrlPatterns(
                    EnumSet.of(DispatcherType.REQUEST), false, mapping);
        }
        setInitParameters(registration::setInitParameter, filter.getInitParameters());
    }

    private static void setInitParameters(final InitParameterSetter setter,
            final Map<String, String> parameters) throws ServletException {
        for (final Map.Entry<String, String> parameter : parameters.entrySet()) {
            if (!setter.set(parameter.getKey(), parameter.getValue())) {
                throw new ServletException("Could not set init parameter "
                        + parameter.getKey());
            }
        }
    }

    @FunctionalInterface
    private interface InitParameterSetter {
        boolean set(String name, String value);
    }
}
