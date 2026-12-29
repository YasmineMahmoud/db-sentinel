package com.dbsentinel;

import com.dbsentinel.ci.QualityGate;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class BatchGateTest {
    @Autowired MockMvc mvc;
    @Autowired QualityGate gate;
    @TempDir Path root;

    private MockMultipartFile file(String name, String sql) {
        return new MockMultipartFile("file", name, "text/plain", sql.getBytes(StandardCharsets.UTF_8));
    }

    @Test void partialResultsPreserveOrderAndDuplicateNames() throws Exception {
        mvc.perform(multipart("/scan/batch").file(file("a.sql","SELECT 1;"))
            .file(file("bad.sql","DELETE FROM t WHERE ("))
            .file(file("a.sql","DELETE FROM t; UPDATE t SET id=0;"))
            .file(file("a.txt","SELECT 1;")))
            .andExpect(status().isOk()).andExpect(jsonPath("$.scanned").value(2))
            .andExpect(jsonPath("$.failed").value(2)).andExpect(jsonPath("$.statements").value(3))
            .andExpect(jsonPath("$.findings").value(2))
            .andExpect(jsonPath("$.files[0].result.findings.length()").value(0))
            .andExpect(jsonPath("$.files[1].error").isString())
            .andExpect(jsonPath("$.files[2].result.findings.length()").value(2));
    }

    @Test void countLimit() throws Exception {
        var request = multipart("/scan/batch");
        for (int i = 0; i < 10; i++) request.file(file("test.sql","SELECT 1;"));
        mvc.perform(request).andExpect(status().isOk()).andExpect(jsonPath("$.scanned").value(10));
        mvc.perform(request.file(file("extra.sql","SELECT 1;"))).andExpect(status().isBadRequest());
    }

    @Test void emptyBatch() throws Exception {
        mvc.perform(multipart("/scan/batch")).andExpect(status().isBadRequest());
    }

    @Test void allFailed() throws Exception {
        mvc.perform(multipart("/scan/batch").file(file("empty.sql","")))
            .andExpect(jsonPath("$.failed").value(1)).andExpect(jsonPath("$.scanned").value(0));
    }

    @Test void gateThresholdsAndErrors() throws Exception {
        String dir = root.toString();
        assertEquals(2, gate.run(dir,"HIGH",true));
        var script = Files.createDirectory(root.resolve("nested")).resolve("demo.SQL");
        Files.writeString(script,"SELECT 1;");
        assertEquals(0, gate.run(dir,"HIGH",true));
        Files.writeString(script,"DELETE FROM t;");
        assertEquals(1, gate.run(dir,"HIGH",true));
        assertEquals(0, gate.run(dir,"CRITICAL",true));
        Files.writeString(script,"GRANT SELECT ON t TO reader;");
        assertEquals(2, gate.run(dir,"HIGH",true));
        assertEquals(0, gate.run(dir,"HIGH",false));
        Files.writeString(script,"DELETE FROM t WHERE (");
        assertEquals(2, gate.run(dir,"HIGH",true));
    }
}
