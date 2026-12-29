# DBSentinel Web

Local review of one UTF-8 .sql file (up to 2 MB). Plain JavaScript submits the form to POST /scan using FormData. Spring Boot returns JSON. The page renders findings with textContent. Enable JavaScript in your browser. No frontend build step is required.

## Build and run

Use JDK 21 and Maven 3.9+. Maven needs access to Maven Central on first build. From the folder containing pom.xml, run in PowerShell:

~~~powershell
java -version
mvn -version
mvn clean package
java -jar target/db-sentinel-web-0.5.0.jar
~~~

Open http://127.0.0.1:8080 and choose a sample. Stop with Ctrl+C before rebuilding on Windows. For tests alone run mvn test.

| Sample | Expected |
| --- | --- |
| samples/security.sql | 7 findings, six new rules plus SQL-021 |
| samples/integrity.sql | 11 findings, SQL-010 through SQL-020 |
| samples/access.sql | 10 findings, SQL-021 through SQL-030 |
| samples/review.sql | 9 findings across 8 statements, including 5 token-only statements |
| samples/risk.sql | HIGH on line 3 |
| samples/filtered.sql | Zero findings |
| samples/invalid.sql | Scan incomplete (422) |

Optional HTTP check in a second terminal from the same directory:

~~~powershell
curl.exe -i -F "file=@samples/risk.sql" http://127.0.0.1:8080/scan
~~~


## What the scanner checks

Use the samples as input only. Never execute them against a database. They mix dialects and include destructive operations and fictional credentials.

Spring injects each SecurityRule component into RuleEngine. Each check emits at most one finding per top-level statement, with the statement start line. RuleId stores the stable identifier, title, severity and category. The browser renders the JSON response using textContent.

| ID | Check | Severity | Category |
| --- | --- | --- | --- |
| SQL-001 | DELETE without WHERE | HIGH | DATA_INTEGRITY |
| SQL-002 | UPDATE without WHERE | HIGH | DATA_INTEGRITY |
| SQL-003 | DROP TABLE | HIGH | DATA_INTEGRITY |
| SQL-004 | DROP DATABASE | CRITICAL | DATA_INTEGRITY |
| SQL-005 | Broad privileges | HIGH | SECURITY_MISCONFIGURATION |
| SQL-006 | Wildcard account host | HIGH | SECURITY_MISCONFIGURATION |
| SQL-007 | Hardcoded credential | CRITICAL | SECURITY_WEAKNESS |
| SQL-008 | Empty password | CRITICAL | SECURITY_WEAKNESS |
| SQL-009 | Dynamic SQL indicator | MEDIUM | SECURITY_INDICATOR |
| SQL-010 | TRUNCATE TABLE | HIGH | DATA_INTEGRITY |
| SQL-011 | DELETE with always-true filter | HIGH | DATA_INTEGRITY |
| SQL-012 | UPDATE with always-true filter | HIGH | DATA_INTEGRITY |
| SQL-013 | DROP SCHEMA | CRITICAL | DATA_INTEGRITY |
| SQL-014 | DROP USER | HIGH | OPERATIONAL_RISK |
| SQL-015 | DROP INDEX | MEDIUM | OPERATIONAL_RISK |
| SQL-016 | DROP COLUMN | HIGH | DATA_INTEGRITY |
| SQL-017 | DROP CONSTRAINT | HIGH | DATA_INTEGRITY |
| SQL-018 | Foreign key checks disabled | MEDIUM | DATA_INTEGRITY |
| SQL-019 | Trigger disabled | HIGH | DATA_INTEGRITY |
| SQL-020 | Constraint validation disabled | HIGH | DATA_INTEGRITY |
| SQL-021 | WITH GRANT OPTION | HIGH | SECURITY_MISCONFIGURATION |
| SQL-022 | Administrative privilege | CRITICAL | SECURITY_MISCONFIGURATION |
| SQL-023 | Grant to PUBLIC | HIGH | SECURITY_MISCONFIGURATION |
| SQL-024 | Superuser account | CRITICAL | SECURITY_MISCONFIGURATION |
| SQL-025 | Database administrator role | CRITICAL | SECURITY_MISCONFIGURATION |
| SQL-026 | Password expiration disabled | MEDIUM | SECURITY_MISCONFIGURATION |
| SQL-027 | Credential in connection string | CRITICAL | SECURITY_WEAKNESS |
| SQL-028 | Legacy authentication plugin | HIGH | SECURITY_MISCONFIGURATION |
| SQL-029 | WITH ADMIN OPTION | HIGH | SECURITY_MISCONFIGURATION |
| SQL-030 | File-system privilege | CRITICAL | SECURITY_MISCONFIGURATION |
| SQL-031 | Possible hardcoded API key or token | CRITICAL | SECURITY_WEAKNESS |
| SQL-032 | Embedded private key material | CRITICAL | SECURITY_WEAKNESS |
| SQL-033 | Possible plaintext password in INSERT | CRITICAL | SECURITY_WEAKNESS |
| SQL-034 | Sensitive literal in INSERT | HIGH | SECURITY_INDICATOR |
| SQL-035 | Broad grant on sensitive table | HIGH | SECURITY_MISCONFIGURATION |
| SQL-037 | Potential sensitive exposure through view | HIGH | SECURITY_INDICATOR |

## Security review in v0.5.0

The UI groups matches by category. Each finding includes a confidence level for the pattern match, separate from impact severity. This is a rule author estimate, not a calibrated probability. The API reports the filename, counts and finding metadata. It omits SQL and matched values. Avoid putting secrets in filenames.

Edit the four dbsentinel properties in src/main/resources/application.properties and rebuild, or override them when launching the JAR. Use comma-separated, unqualified, case-insensitive names. Each property replaces its default list.

~~~powershell
java -jar target/db-sentinel-web-0.5.0.jar --dbsentinel.sensitive-tables=customers,members --dbsentinel.sensitive-columns=member_code,ssn
~~~

- SQL-031 checks selected GitHub, Stripe and Bearer patterns in quoted literals, configured token assignments and explicit INSERT columns. SQL-032 checks paired private key markers. Neither verifies that a secret works.
- SQL-033 and SQL-034 map explicit INSERT columns to literal VALUES by position, including multiple rows. Common hash prefixes, placeholders and nulls can be skipped. INSERT SELECT and implicit column order require more context. The checks cannot establish what is ultimately stored.
- SQL-035 checks named sensitive tables for ALL, PUBLIC, wildcard-host or delegable grants. SQL-037 checks direct column projections and wildcard selection from a sensitive primary table in a simple view. Complex joins, expressions, nested queries and effective rights require separate review.
- SQL-036 and SQL-038 remain reserved. The scanner cannot infer credential policy or missing permissions without context.

CWE references are candidate classifications only. See [CWE-798](https://cwe.mitre.org/data/definitions/798.html), [CWE-321](https://cwe.mitre.org/data/definitions/321.html), [CWE-256](https://cwe.mitre.org/data/definitions/256.html) and [CWE-732](https://cwe.mitre.org/data/definitions/732.html).

## Coverage and limitations

- Use semicolon-separated top-level statements. JSqlParser provides the AST for DELETE, UPDATE, TRUNCATE and supported DROP statements. Constant predicates cover equal integer literals, identical nonempty quoted strings, Boolean true and selected combinations of parentheses, AND and OR. This is a deliberately limited evaluator.
- The limitedStatements counter includes token-only vendor commands such as GRANT, account changes, ALTER TABLE, SET, PREPARE and DROP USER. The scanner uses lexer tokens for these commands without validating their grammar. Comments and quoted strings stay separate from keywords. Unsupported syntax elsewhere can stop a scan.
- Examples in samples/access.sql and samples/integrity.sql illustrate recognized patterns. Administrative grants, authentication plugins, expiration settings and credential-bearing connection strings use selected patterns. SQL-027 checks single-quoted connection literals. SQL-028 checks selected legacy MySQL plugins. These checks cannot establish server configuration or actual access.
- Findings are review prompts. The tool cannot determine intent, prove injection or certify safety. It does not follow application inputs, execute scripts or inspect stored procedure bodies reliably. Use trusted local input only. The service has no authentication or parser isolation. Keep the loopback binding.
