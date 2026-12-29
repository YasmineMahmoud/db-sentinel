package com.dbsentinel;

import com.dbsentinel.model.Finding;
import com.dbsentinel.model.RuleId;
import com.dbsentinel.service.SqlScanService;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.Arguments;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class ReleaseRulesTest {
    @Autowired SqlScanService service;

    static Stream<Arguments> cases() throws Exception {
        var positives = Files.readAllLines(Path.of("samples/integrity.sql"));
        positives.addAll(Files.readAllLines(Path.of("samples/access.sql")));
        var negatives = """
            SELECT 'TRUNCATE TABLE demo';
            DELETE FROM demo WHERE 1=1 AND id=1;
            UPDATE demo SET active=1 WHERE id=id;
            SELECT 'DROP SCHEMA demo';
            CREATE USER demo;
            SELECT 'DROP INDEX idx';
            ALTER TABLE demo ADD COLUMN flag INT;
            ALTER TABLE demo ADD CONSTRAINT c CHECK (id>0);
            SET FOREIGN_KEY_CHECKS = 1;
            ALTER TABLE demo ENABLE TRIGGER ALL;
            ALTER TABLE demo CHECK CONSTRAINT ALL;
            GRANT SELECT ON demo TO reader;
            GRANT SELECT ON demo TO reader;
            GRANT SELECT ON public.demo TO reader;
            CREATE ROLE demo NOSUPERUSER;
            GRANT reader TO demo;
            ALTER USER demo PASSWORD EXPIRE DEFAULT;
            SELECT 'postgresql://example@localhost/demo';
            CREATE USER demo IDENTIFIED WITH caching_sha2_password;
            GRANT reader TO demo;
            GRANT SELECT ON demo TO reader;
            """.lines().toList();
        return IntStream.range(0, 21).mapToObj(i ->
            Arguments.of("SQL-%03d".formatted(i + 10), positives.get(i), negatives.get(i)));
    }

    @ParameterizedTest
    @MethodSource("cases")
    void ruleAndControl(String id, String sql, String control) throws Exception {
        String script = "-- ignored\n" + sql.toLowerCase(java.util.Locale.ROOT).replaceFirst(" ", " /* note */\n");
        var hits = service.scan("test.sql", script).findings();
        assertEquals(1, hits.size());
        assertEquals(id, hits.getFirst().ruleId());
        assertEquals(2, hits.getFirst().line());
        assertTrue(service.scan("control.sql", control + " -- " + sql).findings().isEmpty());
    }

    @Test void uniqueCatalog() {
        assertEquals(36, Arrays.stream(RuleId.values()).map(RuleId::id).distinct().count());
    }

    @Test void mixedAndRedacted() throws Exception {
        String sql = Files.readString(Path.of("samples/integrity.sql")) +
                     Files.readString(Path.of("samples/access.sql"));
        var report = service.scan("mixed.sql", sql);
        assertEquals(21, report.statements());
        assertEquals(21, report.findings().stream().map(Finding::ruleId).distinct().count());
        assertFalse(report.toString().contains("dummy"));
    }

    @Test void trueBranch() throws Exception {
        assertEquals("SQL-011", service.scan("demo.sql", "DELETE FROM demo WHERE id=1 OR 1=1;")
            .findings().getFirst().ruleId());
    }
}
