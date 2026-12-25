"""Runs the use cases of a BI tool with trino-python-client and its SQLAlchemy dialect and prints one JSON object per case."""
import datetime
import decimal
import json
import sys
import threading
import time
import uuid
from zoneinfo import ZoneInfo

import trino
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, inspect, select, text
from trino.exceptions import TrinoUserError

host, port, headers = "127.0.0.1", int(sys.argv[1]), json.loads(sys.argv[2])


def report(case, run):
    try:
        value = run()
    except Exception as error:  # a failing case must not hide the others
        value = "failed: " + repr(error)
    print(json.dumps({"case": case, "value": value}, default=str), flush=True)


def connect(**options):
    return trino.dbapi.connect(host=host, port=port, user="ada", catalog="default", schema="main", source="parity-python", http_headers=headers, **options)


def query(sql, parameters=None, **options):
    cursor = connect(**options).cursor()
    cursor.execute(sql, parameters)
    return cursor, cursor.fetchall()


def refusal(sql):
    try:
        query(sql)
        return None
    except TrinoUserError as error:
        return [error.error_name, error.error_code]


engine = create_engine(f"trino://ada@{host}:{port}/default/main", connect_args={"http_headers": headers, "source": "parity-superset"})
with engine.connect() as connection:
    inspector = inspect(connection)
    report("version", lambda: list(engine.dialect.server_version_info))
    report("catalogs", lambda: engine.dialect.get_catalog_names(connection))
    report("schemas", lambda: inspector.get_schema_names())
    report("tables", lambda: sorted(inspector.get_table_names("main")))
    report("default_schema_tables", lambda: sorted(inspector.get_table_names()))
    report("views", lambda: inspector.get_view_names("main"))
    report("has_table", lambda: [inspector.has_table("air1", "main"), inspector.has_table("absent", "main")])
    report("columns", lambda: [[c["name"], str(c["type"])] for c in inspector.get_columns("facts", "main")])
    report("comment", lambda: inspector.get_table_comment("air1", "main"))
    report("indexes", lambda: inspector.get_indexes("air1", "main"))
    air1 = Table("air1", MetaData(), Column("id", Integer), Column("client_id", Integer), schema="main")
    orm = select(air1.c.id).where(air1.c.id > 5, air1.c.client_id.in_([3, 4, 5])).order_by(air1.c.id).limit(3)
    report("orm_query", lambda: [row.id for row in connection.execute(orm)])
    report("bound_text", lambda: [row.id for row in connection.execute(text("SELECT id FROM air1 WHERE id = :id"), {"id": 7})])

typed = (decimal.Decimal("12.34"), "O'Brien ?", datetime.date(2026, 2, 28), datetime.datetime(2026, 2, 28, 10, 11, 12), True, 9007199254740993,
         uuid.UUID("12151fd2-7586-11e9-8f9e-2a86e4085a59"))
typed_sql = "SELECT id FROM facts WHERE amount = ? AND name = ? AND day = ? AND at = ? AND flag = ? AND big = ? AND token = ?"
for legacy, suffix in ((False, "_immediate"), (True, "_prepared")):
    report("parameters" + suffix, lambda: query("SELECT id FROM air1 WHERE id >= ? ORDER BY id LIMIT ?", (6, 2), legacy_prepared_statements=legacy)[1])
    aware = [datetime.datetime(2026, 2, 28, 12, 11, 12, tzinfo=datetime.timezone(datetime.timedelta(hours=2))), datetime.datetime(2026, 2, 28, 5, 11, 12, tzinfo=ZoneInfo("America/New_York"))]
    report("aware_parameters" + suffix, lambda: [query("SELECT id FROM facts WHERE instant = ?", (value,), legacy_prepared_statements=legacy)[1] for value in aware])
    report("typed_parameters" + suffix, lambda: query(typed_sql, typed, legacy_prepared_statements=legacy)[1])

facts = "SELECT id, big, amount, ratio, flag, day, at, instant, name, token FROM facts WHERE id = 1"
report("types", lambda: [column.type_code for column in query(facts)[0].description])
report("values", lambda: [repr(value) for value in query(facts)[1][0]])
report("describe", lambda: [[c.name, c.type] for c in connect().cursor().describe("SELECT id, amount AS total FROM facts WHERE id = ?")])


def paging():
    rows = query("SELECT id FROM numbers ORDER BY id")[1]
    return [len(rows), rows[0][0], rows[-1][0]]


report("paging", paging)
for case, sql in (("missing_table", "SELECT * FROM absent"), ("hidden_table", "SELECT * FROM crane"), ("syntax", "SELEC 1"), ("write", "DELETE FROM air1"),
                  ("describe_hidden", "DESCRIBE crane"), ("transaction", "START TRANSACTION")):
    report("error_" + case, lambda: refusal(sql))


def cancel():
    cursor = connect().cursor()
    outcome = []

    def run():
        try:
            cursor.execute("SELECT id, waited FROM slow")
            outcome.append(["finished", len(cursor.fetchall())])
        except Exception as error:  # the client reports a cancelled statement in more than one way
            outcome.append([type(error).__name__, getattr(error, "error_name", None)])

    started = time.monotonic()
    worker = threading.Thread(target=run)
    worker.start()
    time.sleep(3)
    cursor.cancel()
    worker.join(30)
    return {"alive": worker.is_alive(), "seconds": round(time.monotonic() - started, 1), "outcome": outcome}


report("cancel", cancel)
