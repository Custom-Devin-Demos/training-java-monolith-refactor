package com.sourcegraph.demo.bigbadmonolith.service;

import com.sourcegraph.demo.bigbadmonolith.dao.ConnectionManager;
import jakarta.servlet.http.HttpServletRequest;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.logging.Level;
import java.util.logging.Logger;

public final class ReportAccessControl {
    private static final Logger LOGGER = Logger.getLogger(ReportAccessControl.class.getName());

    private ReportAccessControl() {
    }

    public static boolean isBillingAdmin(HttpServletRequest request) {
        return request.isUserInRole("billing-admin");
    }

    public static Long parseCustomerId(String raw) {
        if (raw == null) {
            return null;
        }

        String value = raw.trim();
        if (value.isEmpty() || !value.matches("\\d{1,18}")) {
            return null;
        }

        try {
            return Long.valueOf(value);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static boolean canViewCustomer(HttpServletRequest request, long customerId) {
        if (request.getRemoteUser() == null) {
            return false;
        }
        if (isBillingAdmin(request)) {
            return true;
        }

        String sql = "SELECT id FROM customers WHERE LOWER(email) = LOWER(?)";
        try (Connection connection = ConnectionManager.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, request.getRemoteUser());
            try (ResultSet results = statement.executeQuery()) {
                while (results.next()) {
                    if (results.getLong("id") == customerId) {
                        return true;
                    }
                }
            }
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "Unable to verify customer report access", e);
        }

        return false;
    }
}
