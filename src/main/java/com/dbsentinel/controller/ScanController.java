package com.dbsentinel.controller;

import com.dbsentinel.model.ScanResult;
import com.dbsentinel.model.FileReview;
import com.dbsentinel.model.BatchResult;
import com.dbsentinel.service.SqlScanService;
import com.dbsentinel.validator.FileValidator;
import java.io.IOException;
import java.util.List;
import net.sf.jsqlparser.JSQLParserException;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class ScanController {
    private final FileValidator validator;
    private final SqlScanService service;

    public ScanController(FileValidator validator, SqlScanService service) {
        this.validator = validator;
        this.service = service;
    }

    @PostMapping(value="/scan", consumes="multipart/form-data", produces="application/json")
    public ScanResult scan(@RequestParam(value="file", required=false) List<MultipartFile> files)
            throws IOException, JSQLParserException {
        var script = validator.read(files);
        return service.scan(script.name(), script.sql());
    }

    @PostMapping(value="/scan/batch", consumes="multipart/form-data", produces="application/json")
    public BatchResult batch(@RequestParam(value="file", required=false) List<MultipartFile> files) {
        if (files == null || files.isEmpty() || files.size() > 10) {
            throw new IllegalArgumentException("Choose between 1 and 10 SQL files.");
        }
        return BatchResult.summarize(files.stream().map(this::review).toList());
    }

    private FileReview review(MultipartFile file) {
        String name = org.springframework.util.StringUtils.getFilename(
            org.springframework.util.StringUtils.cleanPath(
                java.util.Objects.toString(file.getOriginalFilename(), "")));
        try {
            var report = scan(List.of(file));
            return new FileReview(report.filename(), report, null);
        } catch (JSQLParserException e) {
            return new FileReview(name, null, "Check for unfinished statements or unsupported syntax.");
        } catch (IOException | IllegalArgumentException e) {
            return new FileReview(name, null, "Choose a non-empty UTF-8 .sql file.");
        }
    }
}
