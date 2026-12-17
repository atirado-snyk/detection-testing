// CASE:C1 SQL injection in Java (JDBC). Snyk Customer code between the markers is verbatim except "..." -> "return null;".
package com.example.asis;

import com.example.asis.model.User;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class C1UserController {

    private Connection conn;

    // --- Snyk Customer code start ---
    @GetMapping("/user")
    public User getUser(@RequestParam String name) throws SQLException {
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) { // CASE:C1 SINK
            return null;
        }
    }
    // --- Snyk Customer code end ---
}
