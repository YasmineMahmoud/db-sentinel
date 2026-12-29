-- Fictional values for static review only.
INSERT INTO integrations (id, api_key) VALUES (1, 'example-token-only');
SELECT '-----BEGIN PRIVATE KEY-----
fictional-key-body
-----END PRIVATE KEY-----';
INSERT INTO users (id, password) VALUES (1, 'example-password-only');
INSERT INTO customers (id, passport_number) VALUES (1, 'example-passport-only');
GRANT SELECT ON payroll TO analyst WITH GRANT OPTION;
CREATE VIEW staff_export AS SELECT ssn FROM employees;
