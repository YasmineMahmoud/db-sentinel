DELETE FROM employees;
UPDATE employees SET active = 0;
DROP TABLE IF EXISTS archive;
DROP DATABASE demo;
GRANT ALL PRIVILEGES ON *.* TO 'demo'@'%';
CREATE USER 'demo'@'localhost' IDENTIFIED BY 'example-only';
ALTER USER 'demo'@'localhost' IDENTIFIED BY '';
PREPARE stmt FROM @query;
