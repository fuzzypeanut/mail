#!/bin/sh
# Runs inside the Rspamd oracle with --network none and writes raw introspection output to /out.
set -eu
o=/out
rspamadm configdump --help >"$o/rspamadm-version.txt" 2>/dev/null
rspamadm configdump -m >"$o/modules.txt" 2>/dev/null
rspamadm configdump -d -j >"$o/symbols.json" 2>/dev/null
rspamadm confighelp -j >"$o/confighelp.json" 2>/dev/null
rspamadm configdump -C >"$o/configdump.json" 2>/dev/null
rspamadm configdump --dynamic -j >"$o/dynamic.json" 2>/dev/null
rspamadm help >"$o/rspamadm-help.txt" 2>/dev/null
rspamc --commands >"$o/rspamc-commands.txt" 2>/dev/null
