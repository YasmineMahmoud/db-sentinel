package com.dbsentinel.model;

public enum RuleId {
    UNFILTERED_DELETE("SQL-001", "DELETE without WHERE", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    UNFILTERED_UPDATE("SQL-002", "UPDATE without WHERE", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    DROP_TABLE("SQL-003", "DROP TABLE", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    DROP_DATABASE("SQL-004", "DROP DATABASE", Severity.CRITICAL, RuleCategory.DATA_INTEGRITY),
    GRANT_ALL("SQL-005", "Broad privileges", Severity.HIGH, RuleCategory.SECURITY_MISCONFIGURATION),
    WILDCARD_HOST("SQL-006", "Wildcard account host", Severity.HIGH, RuleCategory.SECURITY_MISCONFIGURATION),
    HARDCODED_CREDENTIAL("SQL-007", "Hardcoded credential", Severity.CRITICAL, RuleCategory.SECURITY_WEAKNESS),
    EMPTY_PASSWORD("SQL-008", "Empty password", Severity.CRITICAL, RuleCategory.SECURITY_WEAKNESS),
    DYNAMIC_SQL("SQL-009", "Dynamic SQL indicator", Severity.MEDIUM, RuleCategory.SECURITY_INDICATOR),
    TRUNCATE("SQL-010", "TRUNCATE TABLE", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    ALWAYS_TRUE_DELETE("SQL-011", "DELETE with always-true filter", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    ALWAYS_TRUE_UPDATE("SQL-012", "UPDATE with always-true filter", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    DROP_SCHEMA("SQL-013", "DROP SCHEMA", Severity.CRITICAL, RuleCategory.DATA_INTEGRITY),
    DROP_USER("SQL-014", "DROP USER", Severity.HIGH, RuleCategory.OPERATIONAL_RISK),
    DROP_INDEX("SQL-015", "DROP INDEX", Severity.MEDIUM, RuleCategory.OPERATIONAL_RISK),
    DROP_COLUMN("SQL-016", "DROP COLUMN", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    DROP_CONSTRAINT("SQL-017", "DROP CONSTRAINT", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    FOREIGN_KEY_CHECKS("SQL-018", "Foreign key checks disabled", Severity.MEDIUM, RuleCategory.DATA_INTEGRITY),
    DISABLE_TRIGGER("SQL-019", "Trigger disabled", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    DISABLE_CONSTRAINT("SQL-020", "Constraint validation disabled", Severity.HIGH, RuleCategory.DATA_INTEGRITY),
    GRANT_OPTION("SQL-021", "WITH GRANT OPTION", Severity.HIGH, RuleCategory.SECURITY_MISCONFIGURATION),
    ADMINISTRATIVE_PRIVILEGE("SQL-022", "Administrative privilege", Severity.CRITICAL, RuleCategory.SECURITY_MISCONFIGURATION),
    PUBLIC_GRANT("SQL-023", "Grant to PUBLIC", Severity.HIGH, RuleCategory.SECURITY_MISCONFIGURATION),
    SUPERUSER("SQL-024", "Superuser account", Severity.CRITICAL, RuleCategory.SECURITY_MISCONFIGURATION),
    DBA_ROLE("SQL-025", "Database administrator role", Severity.CRITICAL, RuleCategory.SECURITY_MISCONFIGURATION),
    PASSWORD_EXPIRATION("SQL-026", "Password expiration disabled", Severity.MEDIUM, RuleCategory.SECURITY_MISCONFIGURATION),
    CONNECTION_PASSWORD("SQL-027", "Credential in connection string", Severity.CRITICAL, RuleCategory.SECURITY_WEAKNESS),
    LEGACY_AUTHENTICATION("SQL-028", "Legacy authentication plugin", Severity.HIGH, RuleCategory.SECURITY_MISCONFIGURATION),
    ADMIN_OPTION("SQL-029", "WITH ADMIN OPTION", Severity.HIGH, RuleCategory.SECURITY_MISCONFIGURATION),
    FILE_PRIVILEGE("SQL-030", "File-system privilege", Severity.CRITICAL, RuleCategory.SECURITY_MISCONFIGURATION),
    API_TOKEN("SQL-031", "Possible hardcoded API key or token", Severity.CRITICAL, RuleCategory.SECURITY_WEAKNESS),
    PRIVATE_KEY("SQL-032", "Embedded private key material", Severity.CRITICAL, RuleCategory.SECURITY_WEAKNESS),
    PASSWORD_INSERT("SQL-033", "Possible plaintext password in INSERT", Severity.CRITICAL, RuleCategory.SECURITY_WEAKNESS),
    SENSITIVE_INSERT("SQL-034", "Sensitive literal in INSERT", Severity.HIGH, RuleCategory.SECURITY_INDICATOR),
    SENSITIVE_GRANT("SQL-035", "Broad grant on sensitive table", Severity.HIGH, RuleCategory.SECURITY_MISCONFIGURATION),
    SENSITIVE_VIEW("SQL-037", "Potential sensitive exposure through view", Severity.HIGH, RuleCategory.SECURITY_INDICATOR);

    public Confidence confidence() {
        return switch (this) {
            case DYNAMIC_SQL, SENSITIVE_VIEW -> Confidence.LOW;
            case API_TOKEN, PASSWORD_INSERT, SENSITIVE_INSERT, SENSITIVE_GRANT,
                 LEGACY_AUTHENTICATION, ADMINISTRATIVE_PRIVILEGE, CONNECTION_PASSWORD,
                 PASSWORD_EXPIRATION, WILDCARD_HOST -> Confidence.MEDIUM;
            default -> Confidence.HIGH;
        };
    }

    // Possible weakness families, not proof of exploitability.
    public String cwe() {
        return switch (this) {
            case HARDCODED_CREDENTIAL, CONNECTION_PASSWORD, API_TOKEN -> "CWE-798";
            case PRIVATE_KEY -> "CWE-321";
            case PASSWORD_INSERT -> "CWE-256";
            case SENSITIVE_GRANT -> "CWE-732";
            default -> null;
        };
    }

    private final String id;
    private final String title;
    private final Severity severity;
    private final RuleCategory category;

    RuleId(String id, String title, Severity severity, RuleCategory category) {
        this.id = id;
        this.title = title;
        this.severity = severity;
        this.category = category;
    }

    public String id() { return id; }
    public String title() { return title; }
    public Severity severity() { return severity; }
    public RuleCategory category() { return category; }
}
