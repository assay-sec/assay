#!/bin/sh
# SQL injection in GET /rest/products/search param q
# A single quote breaks the SQL query -> SQLite error signature in response.
body=$(curl -s "$TARGET_URL/rest/products/search?q=a%27")
if echo "$body" | grep -q "SQLITE_ERROR"; then
  echo "SQL error signature present"
  exit 0
fi
if echo "$body" | grep -q '"status"'; then
  exit 1
fi
exit 2
