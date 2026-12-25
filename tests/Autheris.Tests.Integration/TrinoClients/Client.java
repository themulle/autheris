import java.sql.Connection;
import java.sql.Date;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.Callable;

/** Runs the use cases of a SQL tool such as DBeaver with the Trino JDBC driver and prints one "case=value" line per case. */
public final class Client
{
    private static String url;
    private static String headers;

    public static void main(String[] args)
            throws Exception
    {
        url = "jdbc:trino://127.0.0.1:" + args[0] + "/default/main";
        headers = args[1];
        try (Connection connection = connect(true)) {
            var meta = connection.getMetaData();
            report("product", () -> meta.getDatabaseProductVersion().isEmpty() ? "none" : "present");
            report("user", () -> meta.getUserName());
            report("valid", () -> connection.isValid(5));
            report("catalogs", () -> rows(meta.getCatalogs(), "TABLE_CAT"));
            report("schemas", () -> rows(meta.getSchemas("default", null), "TABLE_SCHEM"));
            report("tables", () -> rows(meta.getTables("default", "main", "%", new String[] {"TABLE", "VIEW"}), "TABLE_NAME"));
            report("tables_none", () -> rows(meta.getTables("default", "main", "%", new String[] {}), "TABLE_NAME"));
            report("columns", () -> rows(meta.getColumns("default", "main", "facts", "%"), "COLUMN_NAME", "TYPE_NAME", "DATA_TYPE", "ORDINAL_POSITION"));
            report("keys", () -> rows(meta.getPrimaryKeys("default", "main", "air1"), "COLUMN_NAME"));
            report("imported_keys", () -> rows(meta.getImportedKeys("default", "main", "air1"), "PKTABLE_NAME"));
            report("procedures", () -> rows(meta.getProcedures("default", null, null), "PROCEDURE_NAME"));
            report("types", () -> rows(meta.getTypeInfo(), "TYPE_NAME").contains("varchar"));
            report("table_types", () -> rows(meta.getTableTypes(), "TABLE_TYPE"));

            try (Statement statement = connection.createStatement()) {
                report("query", () -> rows(statement.executeQuery("SELECT id FROM air1 WHERE id < 8 ORDER BY id"), "id"));
                report("show_create", () -> rows(statement.executeQuery("SHOW CREATE TABLE air1"), "Create Table").replace("\n", " "));
                report("describe", () -> rows(statement.executeQuery("DESCRIBE air1"), "Column", "Type"));
                report("paging", () -> {
                    try (ResultSet numbers = statement.executeQuery("SELECT id FROM numbers ORDER BY id")) {
                        int count = 0;
                        while (numbers.next()) {
                            count++;
                        }
                        return count;
                    }
                });
                report("use", () -> {
                    statement.execute("USE \"default\".information_schema");
                    return connection.getCatalog() + "." + connection.getSchema();
                });
                report("use_back", () -> {
                    statement.execute("USE main");
                    return connection.getSchema();
                });
            }

            for (String sql : new String[] {"SELECT * FROM absent", "SELECT * FROM crane", "SELEC 1", "DESCRIBE crane"}) {
                report("error " + sql, () -> {
                    try (Statement statement = connection.createStatement()) {
                        statement.executeQuery(sql);
                        return "none";
                    }
                    catch (SQLException e) {
                        return e.getErrorCode();
                    }
                });
            }

            cancel(connection);
        }

        for (boolean explicit : new boolean[] {true, false}) {
            try (Connection connection = connect(explicit)) {
                parameters(connection, explicit ? "prepared" : "immediate");
            }
        }
    }

    private static Connection connect(boolean explicitPrepare)
            throws SQLException
    {
        var properties = new Properties();
        properties.setProperty("user", "ada");
        properties.setProperty("source", "parity-jdbc");
        properties.setProperty("extraHeaders", headers);
        properties.setProperty("explicitPrepare", Boolean.toString(explicitPrepare));
        return DriverManager.getConnection(url, properties);
    }

    private static void parameters(Connection connection, String suffix)
            throws SQLException
    {
        try (var statement = connection.prepareStatement("SELECT id FROM facts WHERE amount = ? AND name = ? AND day = ? AND at = ? AND flag = ? AND big = ? AND id = ?")) {
            statement.setBigDecimal(1, new java.math.BigDecimal("12.34"));
            statement.setString(2, "O'Brien ?");
            statement.setDate(3, Date.valueOf("2026-02-28"));
            statement.setTimestamp(4, Timestamp.valueOf("2026-02-28 10:11:12"));
            statement.setBoolean(5, true);
            statement.setLong(6, 9007199254740993L);
            statement.setInt(7, 1);
            report("parameters_" + suffix, () -> rows(statement.executeQuery(), "id"));
            statement.setNull(2, Types.VARCHAR);
            report("null_parameter_" + suffix, () -> rows(statement.executeQuery(), "id"));
        }

        try (var statement = connection.prepareStatement("SELECT id, amount AS total, name FROM facts WHERE id = ?")) {
            report("prepared_metadata_" + suffix, () -> {
                ResultSetMetaData meta = statement.getMetaData();
                List<String> columns = new ArrayList<>();
                for (int i = 1; i <= meta.getColumnCount(); i++) {
                    columns.add(meta.getColumnLabel(i) + ":" + meta.getColumnTypeName(i));
                }
                return columns;
            });
            report("parameter_count_" + suffix, () -> statement.getParameterMetaData().getParameterCount());
        }
    }

    private static void cancel(Connection connection)
            throws Exception
    {
        long started = System.nanoTime();
        try (Statement statement = connection.createStatement()) {
            var outcome = new String[] {"running"};
            var worker = new Thread(() -> {
                try (ResultSet slow = statement.executeQuery("SELECT id, waited FROM slow")) {
                    slow.next();
                    outcome[0] = "finished";
                }
                catch (SQLException e) {
                    outcome[0] = "cancelled";
                }
            });
            worker.start();
            Thread.sleep(3000);
            statement.cancel();
            worker.join(30_000);
            report("cancel", () -> outcome[0] + (System.nanoTime() - started < 15_000_000_000L ? " early" : " late"));
        }
    }

    private static String rows(ResultSet results, String... columns)
            throws SQLException
    {
        List<String> rows = new ArrayList<>();
        try (results) {
            while (results.next()) {
                List<String> values = new ArrayList<>();
                for (String column : columns) {
                    values.add(results.getString(column));
                }
                rows.add(String.join(":", values));
            }
        }
        return rows.toString();
    }

    private static void report(String name, Callable<Object> run)
    {
        Object value;
        try {
            value = run.call();
        }
        catch (Exception e) { // a failing case must not hide the others
            value = "failed: " + e;
        }
        System.out.println(name + "=" + value);
    }
}
