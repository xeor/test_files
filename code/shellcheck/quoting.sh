#!/bin/sh
# Targets SC2086 (unquoted variable), SC2046 (unquoted command substitution), SC2068 (unquoted $@). Only echoes.
name="test files"
echo $name
echo $(printf '%s\n' a b)
for arg in $@; do
    echo "$arg"
done
