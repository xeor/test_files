#!/bin/bash
# Targets SC2164 (cd without ||), SC2045 (iterating over ls), SC2162 (read without -r), SC2181 (checking $?). Only echoes.
cd /tmp
for file in $(ls); do
    echo "$file"
done
read line < /dev/null
echo "$line" > /dev/null
true
if [ $? -eq 0 ]; then
    echo ok
fi
