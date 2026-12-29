package com.dbsentinel.model;

public record FileReview(String filename, ScanResult result, String error) {}
