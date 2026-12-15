#!/bin/sh
# The OCSP responder of the test PKI:  sh ocsp.sh DIR [PORT]   (runs until killed; each answer is valid for 1 day)
D="${1:?directory}"; cd "$D" && exec openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -port "${2:-8888}" -ndays 1
