package com.dbsentinel;

import com.dbsentinel.service.SqlScanService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties = {"dbsentinel.sensitive-columns=member_code", "dbsentinel.sensitive-tables=members"})
class PolicyTest {
    @Autowired SqlScanService service;

    @Test void configuredColumnOverridesDefault() throws Exception {
        var report = service.scan("a.sql", """
            INSERT INTO people (ssn) VALUES ('demo');
            INSERT INTO people (MEMBER_CODE) VALUES ('demo');
            """);
        assertEquals(1, report.findings().size());
        assertEquals(2, report.findings().getFirst().line());
        assertEquals("SQL-034", report.findings().getFirst().ruleId());
    }

    @Test void configuredTableOverridesDefault() throws Exception {
        var report = service.scan("a.sql", """
            CREATE VIEW v1 AS SELECT * FROM customers;
            CREATE VIEW v2 AS SELECT * FROM members;
            """);
        assertEquals(1, report.findings().size());
        assertEquals(2, report.findings().getFirst().line());
        assertEquals("SQL-037", report.findings().getFirst().ruleId());
    }
}
