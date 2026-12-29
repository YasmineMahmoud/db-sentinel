package com.dbsentinel.model;

import java.util.List;

public record ScanResult(String filename, int statements, long limitedStatements, List<Finding> findings) {}
