namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

public static partial class TrinoMetadataQueryHandler
{
    private static readonly Regex InfoSchemaTokenRegex = new(
        @"\G\s*(?:(?<str>'(?:[^']|'')*')|(?<qid>""[^""]+"")|(?<num>\d+)|(?<id>[A-Za-z_][A-Za-z0-9_]*)|(?<op><>|!=|<=|>=|=|<|>|,|\(|\)|\*))",
        RegexOptions.CultureInvariant, RegexTimeout);

    private readonly record struct InfoToken(char Kind, string Text);

    /// <summary>
    /// The accepted shape of an <c>information_schema</c> query: a select list of output columns (aliases allowed) or <c>*</c>, a WHERE of
    /// comparisons, IN, LIKE (with ESCAPE) and IS [NOT] NULL joined by AND, OR and NOT, ORDER BY on output columns and LIMIT. The rows are
    /// the caller's visible rows, so the expression is evaluated here on them; aggregates, functions, joins and subqueries are refused.
    /// </summary>
    private sealed class InfoSchemaShape
    {
        /// <summary>Levels of parentheses and NOT in a WHERE clause. The parser and the evaluation use one stack frame group per level.</summary>
        private const int MaxNestingDepth = 32;

        private readonly string[] _outputs;
        private readonly List<(string Source, string Alias)>? _items;
        private readonly Func<IReadOnlyDictionary<string, object?>, bool?>? _where;
        private readonly List<(string Source, bool Descending)> _order = [];
        private readonly int? _limit;
        private int _depth;

        private InfoSchemaShape(string[] outputs, string selectList, string trailing, Dictionary<string, string> filters)
        {
            _outputs = outputs;
            Filters = filters;
            var select = selectList.Trim();
            if (select != "*")
            {
                _items = [];
                var tokens = Tokenize(select);
                int i = 0;
                while (true)
                {
                    var source = Column(tokens, ref i);
                    var alias = source;
                    if (i < tokens.Count && tokens[i].Kind == 'i' && tokens[i].Text.Equals("AS", StringComparison.OrdinalIgnoreCase))
                    {
                        i++;
                        alias = Ident(tokens, ref i);
                    }
                    else if (i < tokens.Count && tokens[i].Kind is 'i' or 'q')
                    {
                        alias = Ident(tokens, ref i);
                    }

                    _items.Add((source, alias));
                    if (i == tokens.Count) break;
                    Expect(tokens, ref i, ",");
                }
            }

            var rest = Tokenize(trailing);
            int p = 0;
            if (p < rest.Count && IsWord(rest[p], "WHERE"))
            {
                p++;
                _where = ParseOr(rest, ref p);
            }

            if (p < rest.Count && IsWord(rest[p], "ORDER"))
            {
                p++;
                if (p >= rest.Count || !IsWord(rest[p], "BY")) throw TrinoJdbcMetadataShapes.NotSupported();
                p++;
                while (true)
                {
                    string source;
                    if (p < rest.Count && rest[p].Kind == 'n')
                    {
                        var names = _items is null ? _outputs : _items.Select(static x => x.Alias).ToArray();
                        if (!int.TryParse(rest[p++].Text, NumberStyles.None, CultureInfo.InvariantCulture, out var ordinal) || ordinal < 1 || ordinal > names.Length) throw TrinoJdbcMetadataShapes.NotSupported();
                        source = names[ordinal - 1];
                    }
                    else
                    {
                        source = Ident(rest, ref p);
                    }

                    bool desc = false;
                    if (p < rest.Count && IsWord(rest[p], "DESC")) { desc = true; p++; }
                    else if (p < rest.Count && IsWord(rest[p], "ASC")) { p++; }
                    _order.Add((source, desc));
                    if (_order.Count > outputs.Length) throw TrinoJdbcMetadataShapes.NotSupported();
                    if (p < rest.Count && rest[p].Text == ",") { p++; continue; }
                    break;
                }
            }

            if (p < rest.Count && IsWord(rest[p], "LIMIT"))
            {
                p++;
                if (p >= rest.Count || rest[p].Kind != 'n' || !int.TryParse(rest[p].Text, NumberStyles.None, CultureInfo.InvariantCulture, out var limit)) throw TrinoJdbcMetadataShapes.NotSupported();
                _limit = limit;
                p++;
            }

            if (p != rest.Count) throw TrinoJdbcMetadataShapes.NotSupported();
        }

        /// <summary>Equalities of the top-level AND chain on the catalog columns; they narrow the tables read before the full expression runs.</summary>
        public Dictionary<string, string> Filters { get; }

        public static InfoSchemaShape Parse(Match match, string normalizedSql)
        {
            if (normalizedSql.Length > TrinoJdbcMetadataShapes.MaxClauseLength) throw TrinoJdbcMetadataShapes.NotSupported();
            TrinoJdbcMetadataShapes.EnsureNotMixed(normalizedSql[6..]);
            var view = match.Groups[2].Value.ToLowerInvariant();
            var selectList = match.Groups[1].Value;
            var trailing = match.Groups[3].Success ? match.Groups[3].Value : string.Empty;
            var outputs = view switch
            {
                "schemata" => new[] { "catalog_name", "schema_name" },
                "tables" => ["table_catalog", "table_schema", "table_name", "table_type"],
                _ => ["table_catalog", "table_schema", "table_name", "column_name", "ordinal_position", "is_nullable", "data_type"]
            };
            var filters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var part in Regex.Split(trailing, @"\s+AND\s+", RegexOptions.IgnoreCase, RegexTimeout))
            {
                var m = Regex.Match(part.Trim(), @"^(?:WHERE\s+)?(table_catalog|table_schema|table_name|catalog_name|schema_name|column_name)\s*=\s*'([^']*)'(?:\s+(?:ORDER|LIMIT)\b.*)?$",
                    RegexOptions.IgnoreCase | RegexOptions.Singleline, RegexTimeout);
                if (m.Success && trailing.IndexOf(" OR ", StringComparison.OrdinalIgnoreCase) < 0 && trailing.IndexOf("NOT", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    filters[m.Groups[1].Value] = m.Groups[2].Value;
                }
            }

            var shape = new InfoSchemaShape(outputs, selectList, trailing, filters);
            // Filters are only a narrowing hint when two equalities on one column agree.
            return shape;
        }

        public IReadOnlyList<string> Columns(IReadOnlyList<string> all) => _items is null ? all : _items.Select(static x => x.Alias).ToList();

        public IReadOnlyList<IReadOnlyDictionary<string, object?>> Apply(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows)
        {
            IEnumerable<IReadOnlyDictionary<string, object?>> result = _where is null ? rows : rows.Where(r => _where(r) == true);
            if (_order.Count > 0)
            {
                IOrderedEnumerable<IReadOnlyDictionary<string, object?>>? ordered = null;
                foreach (var (source, desc) in _order)
                {
                    var key = _items?.FirstOrDefault(x => string.Equals(x.Alias, source, StringComparison.OrdinalIgnoreCase)).Source ?? source;
                    Func<IReadOnlyDictionary<string, object?>, object?> by = r => r.TryGetValue(key, out var v) ? v : null;
                    ordered = ordered is null
                        ? (desc ? result.OrderByDescending(by, ValueComparer.Instance) : result.OrderBy(by, ValueComparer.Instance))
                        : (desc ? ordered.ThenByDescending(by, ValueComparer.Instance) : ordered.ThenBy(by, ValueComparer.Instance));
                }

                result = ordered!;
            }

            if (_limit is { } limit) result = result.Take(limit);
            var list = result.ToList();
            if (_items is null) return list;
            return list.Select(row => (IReadOnlyDictionary<string, object?>)_items.DistinctBy(static x => x.Alias, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(x => x.Alias, x => row.TryGetValue(x.Source, out var v) ? v : null, StringComparer.OrdinalIgnoreCase)).ToList();
        }

        private sealed class ValueComparer : IComparer<object?>
        {
            public static readonly ValueComparer Instance = new();

            public int Compare(object? x, object? y) => Compare(x, y, out _);

            public static int Compare(object? x, object? y, out bool numeric)
            {
                numeric = false;
                if (x is null || y is null) return x is null ? (y is null ? 0 : -1) : 1;
                if (TryNumber(x, out var a) && TryNumber(y, out var b)) { numeric = true; return a.CompareTo(b); }
                return string.Compare(Convert.ToString(x, CultureInfo.InvariantCulture), Convert.ToString(y, CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase);
            }

            private static bool TryNumber(object v, out decimal n)
            {
                switch (v)
                {
                    case int i: n = i; return true;
                    case long l: n = l; return true;
                    default: n = 0; return false;
                }
            }
        }

        private List<InfoToken> Tokenize(string text)
        {
            var tokens = new List<InfoToken>();
            int pos = 0;
            while (pos < text.Length)
            {
                if (text.AsSpan(pos).IsWhiteSpace()) break;
                var m = InfoSchemaTokenRegex.Match(text, pos);
                if (!m.Success) throw TrinoJdbcMetadataShapes.NotSupported();
                if (m.Groups["str"].Success) tokens.Add(new('s', m.Groups["str"].Value[1..^1].Replace("''", "'", StringComparison.Ordinal)));
                else if (m.Groups["qid"].Success) tokens.Add(new('q', m.Groups["qid"].Value[1..^1]));
                else if (m.Groups["num"].Success) tokens.Add(new('n', m.Groups["num"].Value));
                else if (m.Groups["id"].Success) tokens.Add(new('i', m.Groups["id"].Value));
                else tokens.Add(new('o', m.Groups["op"].Value));
                pos = m.Index + m.Length;
            }

            return tokens;
        }

        private static bool IsWord(InfoToken t, string word) => t.Kind == 'i' && t.Text.Equals(word, StringComparison.OrdinalIgnoreCase);

        private static void Expect(List<InfoToken> t, ref int i, string op)
        {
            if (i >= t.Count || t[i].Kind != 'o' || t[i].Text != op) throw TrinoJdbcMetadataShapes.NotSupported();
            i++;
        }

        private static string Ident(List<InfoToken> t, ref int i)
        {
            if (i >= t.Count || t[i].Kind is not ('i' or 'q')) throw TrinoJdbcMetadataShapes.NotSupported();
            return t[i++].Text;
        }

        /// <summary>A source column of the relation; a name outside the relation is refused.</summary>
        private string Column(List<InfoToken> t, ref int i)
        {
            var name = Ident(t, ref i);
            var column = _outputs.FirstOrDefault(o => string.Equals(o, name, StringComparison.OrdinalIgnoreCase));
            if (column is null || (i < t.Count && t[i].Text == "(")) throw TrinoJdbcMetadataShapes.NotSupported();
            return column;
        }

        private Func<IReadOnlyDictionary<string, object?>, bool?> ParseOr(List<InfoToken> t, ref int i)
        {
            var left = ParseAnd(t, ref i);
            while (i < t.Count && IsWord(t[i], "OR"))
            {
                i++;
                var l = left;
                var r = ParseAnd(t, ref i);
                left = row => { var a = l(row); var b = r(row); return a == true || b == true ? true : (a is null || b is null ? null : false); };
            }

            return left;
        }

        private Func<IReadOnlyDictionary<string, object?>, bool?> ParseAnd(List<InfoToken> t, ref int i)
        {
            var left = ParseNot(t, ref i);
            while (i < t.Count && IsWord(t[i], "AND"))
            {
                i++;
                var l = left;
                var r = ParseNot(t, ref i);
                left = row => { var a = l(row); var b = r(row); return a == false || b == false ? false : (a is null || b is null ? null : true); };
            }

            return left;
        }

        private Func<IReadOnlyDictionary<string, object?>, bool?> ParseNot(List<InfoToken> t, ref int i)
        {
            if (i < t.Count && IsWord(t[i], "NOT"))
            {
                i++;
                EnterLevel();
                var inner = ParseNot(t, ref i);
                _depth--;
                return row => !inner(row);
            }

            if (i < t.Count && t[i].Text == "(" && t[i].Kind == 'o')
            {
                i++;
                EnterLevel();
                var inner = ParseOr(t, ref i);
                _depth--;
                Expect(t, ref i, ")");
                return inner;
            }

            return ParsePredicate(t, ref i);
        }

        private void EnterLevel()
        {
            if (++_depth > MaxNestingDepth) throw TrinoJdbcMetadataShapes.NotSupported();
        }

        private Func<IReadOnlyDictionary<string, object?>, bool?> ParsePredicate(List<InfoToken> t, ref int i)
        {
            var column = Column(t, ref i);
            object? Get(IReadOnlyDictionary<string, object?> row) => row.TryGetValue(column, out var v) ? v : null;
            if (i >= t.Count) throw TrinoJdbcMetadataShapes.NotSupported();

            if (IsWord(t[i], "IS"))
            {
                i++;
                bool negate = i < t.Count && IsWord(t[i], "NOT");
                if (negate) i++;
                if (i >= t.Count || !IsWord(t[i], "NULL")) throw TrinoJdbcMetadataShapes.NotSupported();
                i++;
                return row => (Get(row) is null) != negate;
            }

            bool not = false;
            if (IsWord(t[i], "NOT")) { not = true; i++; }
            if (i < t.Count && IsWord(t[i], "IN"))
            {
                i++;
                Expect(t, ref i, "(");
                var values = new List<object>();
                while (true)
                {
                    values.Add(Literal(t, ref i));
                    if (i < t.Count && t[i].Text == ",") { i++; continue; }
                    break;
                }

                Expect(t, ref i, ")");
                return row => Get(row) is { } v ? values.Any(x => ValueComparer.Compare(v, x, out _) == 0) != not : null;
            }

            if (i < t.Count && IsWord(t[i], "LIKE"))
            {
                i++;
                var pattern = Literal(t, ref i) as string ?? throw TrinoJdbcMetadataShapes.NotSupported();
                char? escape = null;
                if (i < t.Count && IsWord(t[i], "ESCAPE"))
                {
                    i++;
                    var e = Literal(t, ref i) as string;
                    if (e is not { Length: 1 }) throw TrinoJdbcMetadataShapes.NotSupported();
                    escape = e[0];
                }

                var regex = new Regex(LikeToRegex(pattern, escape), RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant, RegexTimeout);
                return row => Get(row) is { } v ? regex.IsMatch(Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty) != not : null;
            }

            if (not || i >= t.Count || t[i].Kind != 'o') throw TrinoJdbcMetadataShapes.NotSupported();
            var op = t[i++].Text;
            var literal = Literal(t, ref i);
            return op switch
            {
                "=" => row => Get(row) is { } v ? ValueComparer.Compare(v, literal, out _) == 0 : null,
                "<>" or "!=" => row => Get(row) is { } v ? ValueComparer.Compare(v, literal, out _) != 0 : null,
                "<" => row => Get(row) is { } v ? ValueComparer.Compare(v, literal, out _) < 0 : null,
                "<=" => row => Get(row) is { } v ? ValueComparer.Compare(v, literal, out _) <= 0 : null,
                ">" => row => Get(row) is { } v ? ValueComparer.Compare(v, literal, out _) > 0 : null,
                ">=" => row => Get(row) is { } v ? ValueComparer.Compare(v, literal, out _) >= 0 : null,
                _ => throw TrinoJdbcMetadataShapes.NotSupported()
            };
        }

        private static object Literal(List<InfoToken> t, ref int i)
        {
            if (i >= t.Count) throw TrinoJdbcMetadataShapes.NotSupported();
            var token = t[i++];
            return token.Kind switch
            {
                's' => token.Text,
                'n' when long.TryParse(token.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) => n,
                _ => throw TrinoJdbcMetadataShapes.NotSupported()
            };
        }

        private static string LikeToRegex(string pattern, char? escape)
        {
            var sb = new StringBuilder("^");
            for (int k = 0; k < pattern.Length; k++)
            {
                var c = pattern[k];
                if (escape is { } e && c == e && k + 1 < pattern.Length) sb.Append(Regex.Escape(pattern[++k].ToString()));
                else if (c == '%') sb.Append(".*");
                else if (c == '_') sb.Append('.');
                else sb.Append(Regex.Escape(c.ToString()));
            }

            return sb.Append('$').ToString();
        }
    }
}
