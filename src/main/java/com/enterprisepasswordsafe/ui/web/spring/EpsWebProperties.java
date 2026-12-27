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

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Spring Boot-bound description of the legacy servlet request pipeline. */
@ConfigurationProperties(prefix = "eps.web")
public class EpsWebProperties {

    private List<ServletSpec> servlets = new ArrayList<>();
    private List<FilterSpec> filters = new ArrayList<>();

    public List<ServletSpec> getServlets() {
        return servlets;
    }

    public void setServlets(final List<ServletSpec> servlets) {
        this.servlets = servlets;
    }

    public List<FilterSpec> getFilters() {
        return filters;
    }

    public void setFilters(final List<FilterSpec> filters) {
        this.filters = filters;
    }

    /** A servlet name, implementation and the mappings from the old descriptor. */
    public static class ServletSpec {
        private String name;
        private String className;
        private List<String> mappings = new ArrayList<>();
        private Map<String, String> initParameters = new LinkedHashMap<>();

        public String getName() {
            return name;
        }

        public void setName(final String name) {
            this.name = name;
        }

        public String getClassName() {
            return className;
        }

        public void setClassName(final String className) {
            this.className = className;
        }

        public List<String> getMappings() {
            return mappings;
        }

        public void setMappings(final List<String> mappings) {
            this.mappings = mappings;
        }

        public Map<String, String> getInitParameters() {
            return initParameters;
        }

        public void setInitParameters(final Map<String, String> initParameters) {
            this.initParameters = initParameters;
        }
    }

    /** A filter and its position in the existing filter chain. */
    public static class FilterSpec {
        private String name;
        private String className;
        private List<String> mappings = new ArrayList<>();
        private Map<String, String> initParameters = new LinkedHashMap<>();
        private int order;

        public String getName() {
            return name;
        }

        public void setName(final String name) {
            this.name = name;
        }

        public String getClassName() {
            return className;
        }

        public void setClassName(final String className) {
            this.className = className;
        }

        public List<String> getMappings() {
            return mappings;
        }

        public void setMappings(final List<String> mappings) {
            this.mappings = mappings;
        }

        public Map<String, String> getInitParameters() {
            return initParameters;
        }

        public void setInitParameters(final Map<String, String> initParameters) {
            this.initParameters = initParameters;
        }

        public int getOrder() {
            return order;
        }

        public void setOrder(final int order) {
            this.order = order;
        }
    }
}
