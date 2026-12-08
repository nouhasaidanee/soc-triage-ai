#!/bin/sh
# Compte en lecture seule pour Grafana (moindre privilège) : il ne peut que lire les tables.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v grafana_pwd="$GRAFANA_DB_PASSWORD" <<'SQL'
CREATE ROLE grafana_ro LOGIN PASSWORD :'grafana_pwd';
GRANT CONNECT ON DATABASE soctriage TO grafana_ro;
GRANT USAGE ON SCHEMA public TO grafana_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE soc IN SCHEMA public GRANT SELECT ON TABLES TO grafana_ro;
SQL
