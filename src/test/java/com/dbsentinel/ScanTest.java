package com.dbsentinel;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.beans.factory.annotation.Autowired;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class ScanTest {
    @Autowired private MockMvc mvc;

    private void verify(String name, String sql, int code, String path, Object expected) throws Exception {
        var file = new MockMultipartFile("file", name, "text/plain", sql.getBytes(UTF_8));
        mvc.perform(multipart("/scan").file(file))
            .andExpect(status().is(code))
            .andExpect(jsonPath(path).value(expected));
    }

    @Test void reportsLine() throws Exception {
        verify("a.sql", "SELECT ';';\r\n-- WHERE\r\nDELETE FROM employees;", 200, "$.findings[0].line", 3);
    }

    @Test void filtered() throws Exception {
        verify("a.SQL", "DELETE FROM employees\nWHERE id = 10;", 200, "$.findings.length()", 0);
    }

    @Test void quotedText() throws Exception {
        verify("a.sql", "SELECT 'DELETE FROM employees;';", 200, "$.findings.length()", 0);
    }

    @Test void invalid() throws Exception {
        verify("a.sql", "DELETE FROM employees WHERE (", 422, "$.message", "Scan incomplete. Check for unfinished statements or unsupported syntax.");
    }

    @Test void wrongExtension() throws Exception {
        verify("a.txt", "SELECT 1;", 400, "$.message", "Choose a .sql file.");
    }

    @Test void empty() throws Exception {
        verify("a.sql", "", 400, "$.message", "Choose one non-empty SQL script.");
    }

    @Test void literalName() throws Exception {
        verify("<b>.sql", "SELECT 1;", 200, "$.filename", "<b>.sql");
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource(delimiter='|', textBlock="""
        UPDATE employees SET active=0; | UPDATE without WHERE
        DROP TABLE IF EXISTS demo; | DROP TABLE
        DROP DATABASE demo; | DROP DATABASE
        GRANT /* note */ ALL PRIVILEGES ON demo.* TO 'reader'@'localhost'; | Broad privileges
        GRANT SELECT ON demo.* TO 'reader'@'%'; | Wildcard account host
        CREATE USER 'reader' IDENTIFIED BY 'fake;secret'; | Hardcoded credential
        ALTER USER 'reader' IDENTIFIED BY ''; | Empty password
        PREPARE s FROM @query; | Dynamic SQL indicator
        EXECUTE IMMEDIATE 'SELECT 1'; | Dynamic SQL indicator
        """)
    void detectsRule(String sql, String title) throws Exception {
        verify("case.sql", sql, 200, "$.findings[0].title", title);
    }

    @Test void mixedScript() throws Exception {
        var sql = java.nio.file.Files.readString(java.nio.file.Path.of("samples/review.sql"));
        var file = new MockMultipartFile("file", "review.sql", "text/plain", sql.getBytes(UTF_8));
        mvc.perform(multipart("/scan").file(file))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.statements").value(8))
            .andExpect(jsonPath("$.limitedStatements").value(5))
            .andExpect(jsonPath("$.findings.length()").value(9))
            .andExpect(jsonPath("$.findings[8].line").value(8))
            .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("example-only"))));
    }

    @Test void filteredAndQuoted() throws Exception {
        verify("a.sql", "UPDATE t SET x=1\nWHERE id=2; SELECT 'DROP TABLE t;'; -- PREPARE s FROM @q",
                200, "$.findings.length()", 0);
    }

    @Test void restrictedGrant() throws Exception {
        verify("a.sql", "GRANT SELECT ON db.* TO 'r'@'localhost';", 200, "$.findings.length()", 0);
    }
}
