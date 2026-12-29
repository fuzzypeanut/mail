# Test code only. Reads the whole log of the transport or the store and prints every line of each message that matters
# after a failed run, because the last lines of a log are long after that moment by then. engine-a.sh and helm.sh use it.
#  - The transport's messages that were not simply delivered: put off, returned, given up, thrown away, or never "removed".
#  - Every message named in the file "missing" (awk -v missing=FILE; one token for each line, which is the local part of the
#    Message-ID), also when the log calls it sent: the transport's lines by the queue ID, the store's by the Message-ID.
#    A missing message without any line is said so. Without the file, or with an empty one, the first point alone.
BEGIN { if (missing != "") while ((getline token < missing) > 0) if (token != "") wanted[token] = 1 }
{
  line[NR] = $0
  if (match($0, /(message-id|msgid)=<[^@>]+@/)) {
    token = substr($0, RSTART, RLENGTH); sub(/^[^<]*</, "", token); sub(/@$/, "", token)
    if (token in wanted) { seen[token] = 1; named[NR] = 1 }
  } else token = ""
  if (match($0, /postfix\/[a-z]+\[[0-9]+\]: [0-9A-Za-z]+: /)) {
    id = substr($0, RSTART, RLENGTH)
    sub(/^[^:]*: /, "", id); sub(/: $/, "", id)
    if (id == "NOQUEUE" || id == "warning" || id == "fatal" || id == "statistics") next
    of[NR] = id
    if (NR in named) odd[id] = 1
    if ($0 ~ /: removed$/) removed[id] = 1
    if ($0 ~ /status=/ && $0 !~ /status=sent/) odd[id] = 1
    if ($0 ~ /: (discard|reject|hold): /) odd[id] = 1
  }
}
END {
  for (n = 1; n <= NR; n++) if (n in named || (n in of && (of[n] in odd || !(of[n] in removed)))) print line[n]
  for (token in wanted) if (!(token in seen)) print "the missing message " token ": no line in this log"
}
