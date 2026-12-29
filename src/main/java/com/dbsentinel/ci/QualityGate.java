package com.dbsentinel.ci;

import com.dbsentinel.model.Severity;
import com.dbsentinel.service.SqlScanService;
import com.dbsentinel.validator.FileValidator;
import java.nio.file.*;
import java.util.Locale;
import org.springframework.stereotype.Component;

@Component
public final class QualityGate {
    private final SqlScanService scanner;
    private final FileValidator validator;

    public QualityGate(SqlScanService scanner, FileValidator validator) {
        this.scanner = scanner;
        this.validator = validator;
    }

    // 0 passed, 1 policy violation, 2 incomplete scan or bad configuration.
    public int run(String directory, String threshold, boolean strict) {
        int exit = 0, count = 0, findings = 0;
        try {
            var level = Severity.valueOf(threshold.toUpperCase(Locale.ROOT));
            Path root = Path.of(directory);
            if (directory.isBlank() || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) return 2;
            try (var paths = Files.walk(root)) {
                for (var it = paths.iterator(); it.hasNext();) {
                    var path = it.next();
                    if (Files.isSymbolicLink(path)) {
                        System.err.println("Symbolic link in scan directory. Review incomplete.");
                        exit = 2;
                        continue;
                    }
                    if (!path.toString().toLowerCase(Locale.ROOT).endsWith(".sql") || Files.isDirectory(path)) continue;
                    count++;
                    String name = root.relativize(path).toString().replaceAll("[^a-zA-Z0-9._/-]", "_");
                    try {
                        if (!Files.isRegularFile(path) || Files.size(path) > 2097152) {
                            throw new IllegalArgumentException();
                        }
                        var script = validator.decode(name, Files.readAllBytes(path));
                        var result = scanner.scan(name, script.sql());
                        if (result.limitedStatements() > 0) {
                            System.out.println("Limited coverage in " + name);
                            if (strict) exit = 2;
                        }
                        for (var hit : result.findings()) {
                            findings++;
                            System.out.printf("Finding %s:%d %s %s %s%n", name, hit.line(),
                                hit.ruleId(), hit.severity(), hit.title());
                            if (hit.severity().ordinal() <= level.ordinal()) exit = Math.max(exit, 1);
                        }
                    } catch (Exception ex) {
                        System.err.println("Incomplete scan for " + name);
                        exit = 2;
                    }
                }
            }
        } catch (Exception ex) {
            System.err.println("Check the scan directory, file permissions and severity threshold.");
            return 2;
        }
        if (count == 0) exit = 2;
        System.out.printf("SQL files: %d | Findings: %d | Gate exit: %d%n", count, findings, exit);
        return exit;
    }
}
