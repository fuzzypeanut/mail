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
# The help of each module by name (PRD 0093 E-4): modules written in Lua register their option paths there, and the
# general confighelp above does not print them. A module without registered help prints nothing or an empty object.
rspamadm configdump -m 2>/dev/null | sed -n 's/^Modules [^:]*://p' | tr ',' '\n' | while read -r module; do
  case $module in "" | *[!a-z0-9_]*) continue ;; esac
  rspamadm confighelp -j "$module" >"$o/confighelp-module-$module.json" 2>/dev/null || true
done
