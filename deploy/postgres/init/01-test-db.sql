-- Separate database used only by the automated test suite.
SELECT 'CREATE DATABASE ivmp_test' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'ivmp_test')\gexec
