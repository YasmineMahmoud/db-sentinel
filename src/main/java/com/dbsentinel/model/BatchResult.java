package com.dbsentinel.model;

import java.util.List;

public record BatchResult(List<FileReview> files, int scanned, int failed, int statements,
                          long limitedStatements, int findings) {
    public static BatchResult summarize(List<FileReview> files) {
        int scanned = 0, statements = 0, findings = 0;
        long limited = 0;
        for (var file : files) {
            var report = file.result();
            if (report == null) continue;
            scanned++;
            statements += report.statements();
            limited += report.limitedStatements();
            findings += report.findings().size();
        }
        return new BatchResult(List.copyOf(files), scanned, files.size() - scanned,
            statements, limited, findings);
    }
}
