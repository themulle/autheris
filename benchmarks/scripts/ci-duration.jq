# Active run time in minutes (2 decimals) of one jobs API response: the length of the
# union of [started_at, completed_at] over measurable jobs. Queue time and idle gaps
# between stages are excluded. Outputs null when no job is measurable.
[ (.jobs // [])[]
  | select(.started_at != null and .completed_at != null and .conclusion != "skipped")
  | { s: (.started_at | fromdateiso8601), e: (.completed_at | fromdateiso8601) }
  | select(.e >= .s) ]
| sort_by(.s)
| if length == 0 then null
  else
    (reduce .[] as $i ({total: 0, cs: null, ce: null};
      if .cs == null then .cs = $i.s | .ce = $i.e
      elif $i.s <= .ce then .ce = ([.ce, $i.e] | max)
      else .total += (.ce - .cs) | .cs = $i.s | .ce = $i.e
      end)
    | (.total + (.ce - .cs)) / 60 * 100 | round / 100)
  end
