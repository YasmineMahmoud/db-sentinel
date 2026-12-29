package com.dbsentinel.service;

import com.dbsentinel.engine.RuleEngine;
import com.dbsentinel.model.ScanResult;
import com.dbsentinel.parser.SqlParser;
import net.sf.jsqlparser.JSQLParserException;
import org.springframework.stereotype.Service;

@Service
public class SqlScanService {
    private final SqlParser parser;
    private final RuleEngine engine;

    public SqlScanService(SqlParser parser, RuleEngine engine) {
        this.parser = parser;
        this.engine = engine;
    }

    public ScanResult scan(String name, String sql) throws JSQLParserException {
        return engine.analyze(name, parser.parse(sql));
    }
}
