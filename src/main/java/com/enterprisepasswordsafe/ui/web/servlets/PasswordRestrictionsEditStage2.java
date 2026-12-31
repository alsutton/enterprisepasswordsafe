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

import com.enterprisepasswordsafe.database.PasswordRestriction;
import com.enterprisepasswordsafe.database.PasswordRestrictionDAO;
import com.enterprisepasswordsafe.ui.web.utils.ServletUtils;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.SQLException;

/**
 * Adds a password restriction to the system
 */

public final class PasswordRestrictionsEditStage2 extends BaseServlet {

	/**
	 * The parameter holding the id of this restriction.
	 */

	public static final String ID_PARAMETER = "id";

	/**
	 * The parameter holding the name of this restriction.
	 */

	public static final String NAME_PARAMETER = "name";

    /**
     * The parameter holding the lifetime for the password.
     */

    public static final String LIFETIME_PARAMETER = "lifetime";

    /**
     * The generic error message for this servlet.
     */

    private static final String GENERIC_ERROR_MESSAGE = "The restriction could not be added.";

    /**
     * The error used when the requested restriction does not exist.
     */
    private static final String RESTRICTION_NOT_FOUND_ERROR = "The restriction could not be found.";

    /**
     * The page users are directed to if there is an error.
     */

    private static final String ERROR_PAGE = "/admin/PasswordRestrictionsEditStage1";

    @Override
    protected String getErrorPage(final HttpServletRequest request) {
        return ERROR_PAGE;
    }

    @Override
	protected void doPost(final HttpServletRequest request, final HttpServletResponse response)
            throws ServletException, IOException {
        String id = request.getParameter(ID_PARAMETER);
        if (id == null || id.isBlank()) {
            throw new ServletException(RESTRICTION_NOT_FOUND_ERROR);
        }

        PasswordRestrictionDAO prDAO = PasswordRestrictionDAO.getInstance();
        PasswordRestriction restriction;
        try {
            restriction = prDAO.getById(id);
        } catch (SQLException ex) {
            throw new ServletException(GENERIC_ERROR_MESSAGE, ex);
        }
        if (restriction == null) {
            throw new ServletException(RESTRICTION_NOT_FOUND_ERROR);
        }

        int specialCount = PasswordRestrictionFormSupport.parseInteger(
                request.getParameter(PasswordRestrictionsAddStage2.SPECIAL_COUNT_PARAMETER),
                "The minimum number of special characters must be an integer value.");
        int numericCount = PasswordRestrictionFormSupport.parseInteger(
                request.getParameter(PasswordRestrictionsAddStage2.NUMERIC_COUNT_PARAMETER),
                "The minimum number of numeric characters must be an integer value.");
        int upperCount = PasswordRestrictionFormSupport.parseInteger(
                request.getParameter(PasswordRestrictionsAddStage2.UPPER_COUNT_PARAMETER),
                "The minimum number of upper case characters must be an integer value.");
        int lowerCount = PasswordRestrictionFormSupport.parseInteger(
                request.getParameter(PasswordRestrictionsAddStage2.LOWER_COUNT_PARAMETER),
                "The minimum number of lower case characters must be an integer value.");
        int minLength = PasswordRestrictionFormSupport.parseInteger(
                request.getParameter(PasswordRestrictionsAddStage2.MIN_SIZE_PARAMETER),
                "The minimum length must be an integer value.");
        int maxLength = PasswordRestrictionFormSupport.parseInteger(
                request.getParameter(PasswordRestrictionsAddStage2.MAX_SIZE_PARAMETER),
                "The maximum length must be an integer value.");
        int lifespan = PasswordRestrictionFormSupport.parseInteger(
                request.getParameter(LIFETIME_PARAMETER),
                "The default validity must be an integer value.");

        String specialCharacters = request.getParameter(
                PasswordRestrictionsAddStage2.SPECIAL_CHARACTERS_PARAMETER);
        String name = request.getParameter(NAME_PARAMETER);
        PasswordRestrictionFormSupport.validate(name, specialCount, numericCount,
                upperCount, lowerCount, minLength, maxLength, lifespan);

        restriction.setMinSpecial(specialCount);
        restriction.setMinNumeric(numericCount);
        restriction.setMinUpper(upperCount);
        restriction.setMinLower(lowerCount);
        restriction.setMinLength(minLength);
        restriction.setMaxLength(maxLength);
        restriction.setLifetime(lifespan);
        restriction.setSpecialCharacters(specialCharacters);
        restriction.setName(name);

        try {
            prDAO.update(restriction);
        } catch (SQLException ex) {
            throw new ServletException(GENERIC_ERROR_MESSAGE, ex);
        }

        ServletUtils.getInstance().generateMessage(request, restriction.getName() + " has been updated.");
        redirectTo(request, response, "/admin/PasswordRestrictions");
    }

    @Override
	public String getServletInfo() {
        return "Adds a password restriction to the system.";
    }
}
