#!/bin/bash
# Targets SC2155 (declare and assign), SC2034 (unused variable), SC2002 (useless cat), SC2129 (repeated redirects). Only echoes.
export BUILD_ID=$(date +%s)
unused="never read"
cat /etc/hostname | tr a-z A-Z
echo one >> /dev/null
echo two >> /dev/null
echo three >> /dev/null
