package com.dbsentinel.controller;

import com.dbsentinel.model.ScanResult;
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
}
