package com.dbsentinel;

import com.dbsentinel.service.SqlScanService;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@AutoConfigureMockMvc
class SecurityReviewTest {
    @Autowired SqlScanService service;
    @Autowired MockMvc mvc;

    @ParameterizedTest
    @CsvSource(delimiter='|', textBlock="""
        SQL-031 | INSERT INTO x (api_key) VALUES ('example') | INSERT INTO x (api_key) VALUES (?)
        SQL-031 | SELECT 'Bearer abcdefghijklmnopqrst' | SELECT 'Bearer '
        SQL-032 | SELECT '-----BEGIN RSA PRIVATE KEY-----example-----END RSA PRIVATE KEY-----' | SELECT '-----BEGIN PUBLIC KEY-----example-----END PUBLIC KEY-----'
        SQL-033 | INSERT INTO users (id,password) VALUES (1,?), (2,'dummy') | INSERT INTO users (id,password) VALUES ('dummy',?)
        SQL-033 | INSERT INTO users (pwd) VALUES ('demo') | INSERT INTO users (pwd) VALUES ('$2b$placeholder')
        SQL-034 | INSERT INTO people ("SSN") VALUES (123) | INSERT INTO people (ssn) VALUES (NULL)
        SQL-035 | GRANT ALL ON app.payroll TO analyst | GRANT SELECT ON app.payroll TO analyst
        SQL-035 | GRANT SELECT ON TABLE customers TO PUBLIC | GRANT SELECT ON TABLE books TO PUBLIC
        SQL-037 | CREATE VIEW v AS SELECT t.ssn AS x FROM t | CREATE VIEW v AS SELECT t.name FROM t
        SQL-037 | CREATE VIEW v AS SELECT * FROM users | CREATE VIEW v AS SELECT * FROM books
        """)
    void specificRule(String id, String positive, String negative) throws Exception {
        var matches = service.scan("test.sql", "-- comment\n" + positive).findings();
        assertTrue(matches.stream().anyMatch(f -> f.ruleId().equals(id) && f.line() == 2));
        assertTrue(service.scan("test.sql", negative + "; -- " + positive).findings()
            .stream().noneMatch(f -> f.ruleId().equals(id)));
    }

    @Test void responseContainsMetadataOnly() throws Exception {
        var file = new MockMultipartFile("file","security.sql","text/plain",
            Files.readAllBytes(Path.of("samples/security.sql")));
        mvc.perform(multipart("/scan").file(file)).andExpect(status().isOk())
            .andExpect(jsonPath("$.findings.length()").value(7))
            .andExpect(jsonPath("$.findings[0].confidence").value("MEDIUM"))
            .andExpect(jsonPath("$.findings[0].cwe").value("CWE-798"))
            .andExpect(content().string(not(containsString("example-"))))
            .andExpect(content().string(not(containsString("fictional-key-body"))));
    }
}
