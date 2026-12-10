# Durations in minutes (2 decimals) of one jobs API response ({jobs: [...]}).
# $dag: the needs: graph of ci.yml as [{id, name, needs: [id...]}] (ci-duration.sh --print-dag).
#
# Output: {critical_path_minutes, active_minutes, critical_path}
# * critical_path_minutes: the longest needs: chain, each job weighted with its compute
#   time completed_at - started_at. Queue time and waits behind independent jobs are not
#   counted, nor are parallel lanes off the chain. All matrix instances of a job form one
#   node weighted with the longest instance. Skipped and never-started jobs weigh 0.
#   A job the graph does not know is a root (fail-safe: the result stays a lower bound).
# * active_minutes: informational, the length of the union of [started_at, completed_at]
#   over measured jobs (idle gaps between stages excluded).
# Both values are null when no job is measurable.

def minutes: . / 60 * 100 | round / 100;

def esc: gsub("(?<c>[.*+?^$()\\[\\]{}|\\\\/])"; "\\\(.c)");

# Regex for the display names a job definition produces: a name template with
# ${{ ... }} expressions matches anything in their place; a plain name also matches the
# default matrix suffix " (a, b)".
def name_regex:
  if test("\\$\\{\\{") then
    "^" + ([splits("\\$\\{\\{[^}]*\\}\\}")] | map(esc) | join(".*")) + "$"
  else
    "^" + esc + "( \\(.*\\))?$"
  end;

def measured:
  select(.started_at != null and .completed_at != null and .conclusion != "skipped")
  | { s: (.started_at | fromdateiso8601), e: (.completed_at | fromdateiso8601) }
  | select(.e >= .s);

(($dag // []) | map(. + {re: (.name | name_regex)})) as $nodes
| [ (.jobs // [])[] | {name: (.name // ""), iv: ([measured] | first)} ] as $jobs
| [ (.jobs // [])[] | measured ] as $intervals
# Exact display-name match first, then the template / matrix match; unknown jobs become roots.
| ( $jobs
    | map(. as $j
          | ([ $nodes[] | select(.name == $j.name) ] + [ $nodes[] | select(.re as $re | $j.name | test($re)) ])
          | {id: (if length > 0 then .[0].id else "job:" + $j.name end),
             dur: (if $j.iv == null then 0 else $j.iv.e - $j.iv.s end)}) ) as $mapped
| ( ($nodes | map({key: .id, value: {needs: (.needs // []), dur: 0}}) | from_entries)
    + ($mapped | map(select(.id | startswith("job:")) | {key: .id, value: {needs: [], dur: 0}}) | from_entries)
  ) as $graph0
| (reduce $mapped[] as $j ($graph0; .[$j.id].dur = ([.[$j.id].dur, $j.dur] | max))) as $graph
# Longest path by relaxation; a needs: graph is acyclic, so |nodes| + 1 rounds suffice.
| (reduce range(0; ($graph | length) + 1) as $_ (
      ($graph | map_values({finish: .dur, prev: null}));
      . as $f
      | reduce ($graph | keys[]) as $k (.;
          ([ $graph[$k].needs[] | select($f[.] != null) | {p: ., t: $f[.].finish} ] | max_by(.t)) as $best
          | if $best == null then .[$k] = {finish: $graph[$k].dur, prev: null}
            else .[$k] = {finish: ($graph[$k].dur + $best.t), prev: $best.p} end))) as $finish
| if ($intervals | length) == 0 then
    {critical_path_minutes: null, active_minutes: null, critical_path: []}
  else
    ($finish | to_entries | max_by(.value.finish)) as $end
    | {
        critical_path_minutes: ($end.value.finish | minutes),
        active_minutes: (
          $intervals
          | sort_by(.s)
          | reduce .[] as $i ({total: 0, cs: null, ce: null};
              if .cs == null then .cs = $i.s | .ce = $i.e
              elif $i.s <= .ce then .ce = ([.ce, $i.e] | max)
              else .total += (.ce - .cs) | .cs = $i.s | .ce = $i.e
              end)
          | (.total + (.ce - .cs)) | minutes),
        critical_path: (
          [ $end.key ]
          | until(($finish[.[0]].prev) == null or length > ($finish | length); [ $finish[.[0]].prev ] + .))
      }
  end
