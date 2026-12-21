#!/bin/sh
# Targets SC2006 (backticks), SC2003 (expr), SC3010 ([[ in sh), SC3020 (&> in sh). Only echoes.
today=`date +%F`
count=`expr 1 + 2`
if [[ "$count" == 3 ]]; then
    echo "$today" &> /dev/null
fi
