# Onboarding: from a database to the first governed query

This page walks through the shortest complete path from a running Autheris install to a first governed query on your own SQL table: register the source, push catalog metadata, make the dataset requestable, check that access is denied, request access, approve it as a different person and read the data. The flow is executed step by step by `tests/Autheris.Tests.Integration/Onboarding/OnboardingFirstGovernedQueryTests.cs`, so the calls below are the calls that are verified.

The examples use the source name `shop` and the dataset `shop.main.orders` (source `shop`, schema `main`, table `orders`). Replace them with your own names.

## 1. Prerequisites

- A running Autheris install with a governance database.
- A reachable SQL database with the table to expose. Use a read-only database account for the gateway.
- Two identities in your identity provider: an administrator holding the governance administrator role (token in `$ADMIN_TOKEN`) and a consumer without that role (token in `$CONSUMER_TOKEN`). The two must be different people: the person who requests access can never approve it.
- The gateway base URL in `$AUTHERIS`.

The catalog write routes and everything under `/api/v1/governance/` are admin APIs. They are reachable only from the internal network (the Helm chart blocks the admin routes at the ingress), so run the administrator steps from an admin workstation or from CI inside that network.

## 2. Register the source

A SQL database is registered through configuration, not through a REST call. Each connection is a named entry below `Gateway:DataSources:Connections`. As environment variables:

```bash
Gateway__DataSources__Connections__shop__Provider=PostgreSql
Gateway__DataSources__Connections__shop__DefaultSchema=main
Gateway__DataSources__Connections__shop__ConnectionString=Host=db.example.internal;Database=shop;Username=autheris_reader;Password=<password>;SSL Mode=VerifyFull
Gateway__DataSources__Allowlist__0=shop
```

A connection other than the default one must be enabled for governed SQL queries through `DataSources:Allowlist` (the REST data, WebSQL and SQL endpoints all run through the governed SQL pipeline). Without that entry every query answers HTTP 403 with `SQL_POLICY_DENIED`, even after approval.

Rules for the connection string:

- It comes from a mounted secret (for the Helm chart: `existingSecret`), never from a values file or the command line.
- Outside Development the gateway requires an encrypted connection with certificate verification: `SSL Mode=VerifyFull` for PostgreSQL, `Encrypt=Mandatory` for SQL Server.
- Use a read-only account that can see only the schema you expose.

The REST route `POST /api/v1/catalog/datasources` registers HTTP (OpenAPI) sources only. It is not part of this flow.

Restart the gateway after changing the configuration.

## 3. Push catalog metadata

The catalog describes the dataset: its columns, native types and primary key. Push it as an administrator:

```bash
curl -X PUT "$AUTHERIS/api/v1/catalog/datasets/shop.main.orders/definition" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"schemaVersion":1,"dataSource":"shop","kind":"table","columns":[{"name":"id","nativeType":"integer"},{"name":"customer","nativeType":"text"},{"name":"amount","nativeType":"numeric(10,2)"}],"primaryKey":["id"]}'
```

Expected: HTTP 200 with `"status":"SAVED"` and `"datasetId":"shop.main.orders"`. The `dataSource` must equal the first part of the dataset id and must be a configured connection, otherwise the call answers HTTP 400. A later push replaces the column set; it answers HTTP 409 when it would remove a classified or masked column, unless the body sets `"acknowledgeProtectionRemoval":true`.

Another way to fill the catalog is the dbt module. This page uses the plain catalog route because it needs no module and no external tool.

A catalog push alone grants nothing. Access still requires an open domain, a consent request and a different approver, as the next steps show.

## 4. Make the dataset requestable

A new dataset lands in the unassigned governance domain, where it cannot be requested. Create an open governance domain and assign the dataset to it:

```bash
curl -X POST "$AUTHERIS/api/v1/governance/domains" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"shop","visibility":"Open"}'
```

Expected: HTTP 201. Note the `id` of the response as `$DOMAIN_ID`.

```bash
curl -X PUT "$AUTHERIS/api/v1/governance/domains/$DOMAIN_ID/tables" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"datasetIds":["shop.main.orders"]}'
```

Expected: HTTP 200 with `"assignedCount":1`.

## 5. Check that access is denied

Before any approval the consumer must not read the data:

```bash
curl -i "$AUTHERIS/api/v1/data/shop/main/orders" -H "Authorization: Bearer $CONSUMER_TOKEN"
```

Expected: HTTP 403 and no rows in the body.

## 6. Request access

The consumer asks for access with a justification of at least ten characters:

```bash
curl -X POST "$AUTHERIS/api/v1/consents/requests" \
  -H "Authorization: Bearer $CONSUMER_TOKEN" -H "Content-Type: application/json" \
  -d '{"kind":"data","objectId":"shop.main.orders","justification":"Onboarding: first governed query","durationDays":7}'
```

Expected: HTTP 201 with `"status":"PENDING"`. Note the `id` as `$REQUEST_ID` and the `version` as `$VERSION`.

## 7. Approve as a different person

The administrator decides. The decider must differ from the requester (four-eyes principle); a requester cannot approve their own request. The decision carries the version the decider saw and an idempotency key, so a retry returns the same decision instead of deciding twice:

```bash
curl -X POST "$AUTHERIS/api/v1/consents/requests/$REQUEST_ID/decision" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -H "Idempotency-Key: onb-decision-1" \
  -d "{\"action\":\"APPROVE\",\"expectedVersion\":$VERSION}"
```

Expected: HTTP 200 and `APPROVED` in the body. Repeating the call with the same `Idempotency-Key` returns the same decision and creates no second grant.

## 8. Run the first governed query

```bash
curl "$AUTHERIS/api/v1/data/shop/main/orders?orderBy=id" -H "Authorization: Bearer $CONSUMER_TOKEN"
```

Expected: HTTP 200 and the rows in the `data` array. The same call answered HTTP 403 in step 5; only the approval changed.

## 9. Next steps

- Restrict rows per caller with row filters and hide sensitive columns with masking. See [developer-guide.md](developer-guide.md).
- Assign an owner group to the domain so that data owners, not only administrators, can approve requests.

This flow is executed by `tests/Autheris.Tests.Integration/Onboarding/OnboardingFirstGovernedQueryTests.cs`.
