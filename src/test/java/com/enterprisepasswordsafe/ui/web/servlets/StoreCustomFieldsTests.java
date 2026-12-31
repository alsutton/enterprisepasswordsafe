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

package com.enterprisepasswordsafe.ui.web.servlets;

import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link StoreCustomFields}, the form handler behind
 * /admin/StoreCustomFields for the default password custom fields edited
 * on admin/configure_custom_fields.jsp.
 *
 * <p>
 * The form posts one indexed row per field — {@code fn_N} (name),
 * {@code fv_N} (value) and an optional {@code fdel_N} checkbox — plus an
 * {@code action} parameter carrying the value of the submit button that
 * was pressed. The servlet compacts the surviving rows into the
 * {@code custom_fn{i}}/{@code custom_fv{i}} configuration options
 * ({@code i} counting only kept rows, from zero), clears the first unused
 * slot, and stops the list at the first null {@code custom_fn} — which is
 * exactly the sequence {@code CustomFieldPopulator} reads back when it
 * renders the form. All happy paths run against the real embedded Derby
 * database, so the stored configuration keys are asserted on the rows
 * actually written.
 *
 * <p>
 * Characterisations of actual (if imperfect) behaviour, pinned so that any
 * change is a deliberate one:
 * <ul>
 * <li>The {@code action=add} placeholder row is stored with the
 * <em>name</em> {@code "custom_fn0N"} — a zero-padded, one-based slot
 * position (e.g. the third field is named {@code custom_fn03}) — rather
 * than a human-readable default name; the user is expected to rename it
 * on the form before storing. The padding is slightly inconsistent at the
 * nine-to-ten field boundary (index 9 produces {@code custom_fn010}).</li>
 * <li>The success message distinguishes an add from an edit: adding uses
 * "The custom fields have been added", while storing changes uses
 * "The custom fields have been updated". SQL failures use the corrected
 * "cannot" wording.</li>
 * <li>Only the first unused slot is cleared. If the previous configuration
 * was longer than the posted form, stale entries beyond that slot are
 * left in the configuration table — they are orphaned but harmless,
 * because every reader stops at the first null {@code custom_fn}.</li>
 * <li>The servlet performs no authorisation check of its own — it never
 * even consults the session's role flags. Non-admin requests to
 * /admin/StoreCustomFields are denied upstream by the admin-area
 * RoleFilter (requiredSessionAttribute=user_is_admin); see
 * RoleFilterTests for the 403-before-the-chain behaviour and
 * ServletRegistrationCharacterizationTests for the /admin/* filter and
 * servlet mappings that make that guarantee hold for this URL.</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
public class StoreCustomFieldsTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;

    private ConfigurationDAO dao;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * The embedded database is shared by every test method in this class,
     * and ConfigurationDAO caches values in a static map, so each test
     * starts by deleting every custom_fn/custom_fv slot the servlet might
     * touch (via the DAO itself, which also drops the cache entries).
     */
    @BeforeEach
    public void clearCustomFieldConfiguration() throws SQLException {
        dao = ConfigurationDAO.getInstance();
        for (int i = 0; i <= 14; i++) {
            dao.delete("custom_fn" + i);
            dao.delete("custom_fv" + i);
        }
    }

    /**
     * Stubs one posted form row: fn_N/fv_N always, plus the fdel_N
     * checkbox (null when the checkbox was not rendered/checked).
     */
    private void givenRow(int index, String name, String value, String deleteFlag) {
        when(request.getParameter("fn_" + index)).thenReturn(name);
        when(request.getParameter("fv_" + index)).thenReturn(value);
        when(request.getParameter("fdel_" + index)).thenReturn(deleteFlag);
    }

    private String storedValue(String key) throws SQLException {
        return dao.get(key, null);
    }

    //------------------------
    // Compaction of the indexed form rows.
    //------------------------

    /**
     * The kept rows must be packed into slots 0..n-1 in form order: a row
     * whose fdel checkbox was submitted (any non-empty value) is skipped
     * without leaving a hole, an empty fdel value keeps the row, and the
     * first unused slot — including any stale configuration previously
     * stored there — is cleared.
     */
    @Test
    public void keptRowsAreCompactedDeletedRowsSkippedAndFirstUnusedSlotCleared() throws Exception {
        // Stale configuration occupying the slot that will become unused
        // after compaction; it must be wiped rather than left dangling.
        dao.set("custom_fn3", "stale-name");
        dao.set("custom_fv3", "stale-value");

        // The Store & Exit button posts no action parameter at all.
        when(request.getParameter("action")).thenReturn(null);
        givenRow(0, "Owner", "alice", "");              // Empty fdel keeps the row.
        givenRow(1, "Temp", "do-not-keep-me", "on");    // Checked checkbox: deleted.
        givenRow(2, "Department", "engineering", null); // Checkbox not submitted.
        givenRow(3, "Location", "london", null);
        // No row 4 is posted; the scan loop must stop at the first null fn_N.
        when(request.getParameter("fn_4")).thenReturn(null);

        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreCustomFields().doPost(request, response);

        assertEquals("Owner", storedValue("custom_fn0"));
        assertEquals("alice", storedValue("custom_fv0"));
        assertEquals("Department", storedValue("custom_fn1"),
                "The deleted row must not leave a hole in the configuration");
        assertEquals("engineering", storedValue("custom_fv1"));
        assertEquals("Location", storedValue("custom_fn2"));
        assertEquals("london", storedValue("custom_fv2"));
        assertNull(storedValue("custom_fn3"),
                "The first unused entry must be cleared");
        assertNull(storedValue("custom_fv3"),
                "The first unused entry must be cleared");
    }

    //------------------------
    // The action=add path.
    //------------------------

    /**
     * With no fields at all (the form state that renders only the
     * "Add new field" button), action=add stores the placeholder row in
     * slot 0, clears slot 1 and redirects back to /admin/CustomFields so
     * the user can name the new field.
     */
    @Test
    public void addActionOnEmptyFormStoresPlaceholderAndRedirectsToCustomFields() throws Exception {
        when(request.getParameter("action")).thenReturn("add");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreCustomFields().doPost(request, response);

        // Characterisation: the placeholder name is the zero-padded
        // one-based slot position, not a human-readable default.
        assertEquals("custom_fn01", storedValue("custom_fn0"));
        assertEquals("Default Value", storedValue("custom_fv0"));
        assertNull(storedValue("custom_fn1"));
        assertNull(storedValue("custom_fv1"));

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The custom fields have been added");
        verify(response).sendRedirect("/eps/admin/CustomFields");
    }

    /**
     * action=add after a deletion must append at the first free slot
     * (here index 2, because the row posted at index 1 was deleted) and
     * name the placeholder after its one-based position ("custom_fn03"),
     * with the slot after the new row cleared. This pins the
     * key-naming/off-by-one behaviour of the add branch against the
     * compacted row count.
     */
    @Test
    public void addActionAfterDeletionAppendsAtNextFreeSlotWithOneBasedPlaceholderName() throws Exception {
        givenRow(0, "Owner", "alice", null);
        givenRow(1, "Temp", "do-not-keep-me", "on");
        givenRow(2, "Department", "engineering", null);
        when(request.getParameter("fn_3")).thenReturn(null);
        when(request.getParameter("action")).thenReturn("add");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreCustomFields().doPost(request, response);

        assertEquals("Owner", storedValue("custom_fn0"));
        assertEquals("alice", storedValue("custom_fv0"));
        assertEquals("Department", storedValue("custom_fn1"));
        assertEquals("engineering", storedValue("custom_fv1"));
        assertEquals("custom_fn03", storedValue("custom_fn2"),
                "The placeholder must be named after its one-based position");
        assertEquals("Default Value", storedValue("custom_fv2"));
        assertNull(storedValue("custom_fn3"),
                "The slot after the appended row must be cleared");
        assertNull(storedValue("custom_fv3"));

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The custom fields have been added");
        verify(response).sendRedirect("/eps/admin/CustomFields");
    }

    //------------------------
    // Non-add actions and empty forms.
    //------------------------

    /**
     * Any action other than exactly "add" (here "store") takes the
     * Store & Exit path: the rows are stored and the user is sent back to
     * the Explorer with the success message — not to /admin/CustomFields.
     */
    @Test
    public void nonAddActionStoresRowsAndRedirectsToExplorerWithSuccessMessage() throws Exception {
        givenRow(0, "Owner", "alice", null);
        when(request.getParameter("fn_1")).thenReturn(null);
        when(request.getParameter("action")).thenReturn("store");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreCustomFields().doPost(request, response);

        assertEquals("Owner", storedValue("custom_fn0"));
        assertEquals("alice", storedValue("custom_fv0"));
        assertNull(storedValue("custom_fn1"));

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The custom fields have been updated");
        verify(response).sendRedirect("/eps/system/Explorer");
    }

    /**
     * A normal edit must retain every surviving row and use the updated
     * success message rather than the add-specific message.
     */
    @Test
    public void editActionStoresMultipleChangedRowsAndUsesUpdatedMessage() throws Exception {
        givenRow(0, "Owner", "bob", null);
        givenRow(1, "Department", "research", null);
        when(request.getParameter("fn_2")).thenReturn(null);
        when(request.getParameter("action")).thenReturn("store");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreCustomFields().doPost(request, response);

        assertEquals("Owner", storedValue("custom_fn0"));
        assertEquals("bob", storedValue("custom_fv0"));
        assertEquals("Department", storedValue("custom_fn1"));
        assertEquals("research", storedValue("custom_fv1"));
        assertNull(storedValue("custom_fn2"));
        assertNull(storedValue("custom_fv2"));

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The custom fields have been updated");
        verify(response).sendRedirect("/eps/system/Explorer");
    }

    /**
     * A form posted with no rows at all (e.g. every row deleted, or the
     * Store & Exit button pressed on an empty list) must still clear any
     * stale configuration — leaving no fields is a legal end state — and
     * take the Explorer redirect. Note the Store & Exit button posts no
     * action parameter at all, so action stays null.
     */
    @Test
    public void emptyFieldListClearsStaleConfigurationAndRedirectsToExplorer() throws Exception {
        // Slot 0 is the slot an empty form leaves unused; slot 1 models a
        // stale entry that can be orphaned in the configuration table (see
        // the note below about clearing only the first unused slot).
        dao.set("custom_fn0", "stale-name");
        dao.set("custom_fv0", "stale-value");
        dao.set("custom_fn1", "older-stale-name");
        dao.set("custom_fv1", "older-stale-value");

        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreCustomFields().doPost(request, response);

        assertNull(storedValue("custom_fn0"),
                "Stale configuration must be cleared even with an empty form");
        assertNull(storedValue("custom_fv0"));

        // Characterisation: the servlet clears only the first unused slot.
        // The stale slot-1 entry survives, but it is unreachable — every
        // reader (CustomFieldPopulator) stops at the first null custom_fn,
        // so the effective field list is empty.
        assertEquals("older-stale-name", storedValue("custom_fn1"));

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The custom fields have been updated");
        verify(response).sendRedirect("/eps/system/Explorer");
    }

    //------------------------
    // Database failure path.
    //------------------------

    /**
     * A SQLException from ConfigurationDAO must be wrapped in a
     * ServletException with the corrected "cannot" message, no success
     * message and no redirect.
     */
    @Test
    public void sqlExceptionIsWrappedInServletExceptionWithoutMessageOrRedirect() throws Exception {
        SQLException sqlException = new SQLException("Simulated database failure");
        ConfigurationDAO failingDao = mock(ConfigurationDAO.class);
        doThrow(sqlException).when(failingDao).set(anyString(), anyString());

        when(request.getParameter("action")).thenReturn(null);
        givenRow(0, "Owner", "alice", null);

        try (MockedStatic<ConfigurationDAO> mockedConfiguration = mockStatic(ConfigurationDAO.class)) {
            mockedConfiguration.when(ConfigurationDAO::getInstance).thenReturn(failingDao);

            ServletException ex = assertThrows(ServletException.class,
                    () -> new StoreCustomFields().doPost(request, response));

            assertEquals("The custom fields cannot be altered at this time.",
                    ex.getMessage(),
                    "The exception message must use the corrected spelling");
            assertSame(sqlException, ex.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getSession(anyBoolean());
        assertNull(storedValue("custom_fn0"),
                "No configuration may be written on the failure path");
    }

    //------------------------
    // Authorisation characterisation (issue #288 proposal 5).
    //------------------------

    /**
     * Characterisation for proposal 5: StoreCustomFields performs no
     * authorisation of its own — it does not even look at the session's
     * role flags — so a request that looks like it comes from a
     * non-admin is still processed by the servlet itself. The actual
     * denial of non-admin requests to /admin/StoreCustomFields happens
     * upstream: the servlet is mapped behind the admin-area RoleFilter
     * (requiredSessionAttribute=user_is_admin), pinned by
     * ServletRegistrationCharacterizationTests, and that filter responds
     * 403 without invoking the rest of the chain when the attribute is
     * missing, pinned by RoleFilterTests. This test pins the servlet-side
     * half of that split, so any future in-servlet authorisation check
     * (or its removal) is a deliberate, visible change.
     */
    @Test
    public void servletDoesNotCheckAdminRoleItselfReliesOnFilterChain() throws Exception {
        when(request.getParameter("action")).thenReturn(null);
        givenRow(0, "Owner", "alice", null);
        when(request.getParameter("fn_1")).thenReturn(null);
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);
        // The session mock carries no attributes at all, so any role-flag
        // lookup would return null — exactly the view a non-admin has.

        new StoreCustomFields().doPost(request, response);

        verify(session, never()).getAttribute(anyString());
        assertEquals("Owner", storedValue("custom_fn0"));
        verify(response).sendRedirect("/eps/system/Explorer");
    }

    //------------------------

    @Test
    public void getServletInfoDescribesTheServlet() {
        assertEquals("Servlet to allow the user to edit the default custom fields.",
                new StoreCustomFields().getServletInfo());
    }
}