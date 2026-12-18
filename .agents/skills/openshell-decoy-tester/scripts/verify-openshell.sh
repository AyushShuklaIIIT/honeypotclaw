#!/usr/bin/env bash
set -euo pipefail

echo "=== 1. Checking OpenShell CLI & Gateway ==="
openshell --version
openshell policy lint policies/honeypot-policy.yaml
openshell status || openshell gateway info

echo "=== 2. Checking Policy & Decoy Workspace ==="
ls -la policies/honeypot-policy.yaml
ls -la decoy-workspace/

echo "=== 3. Checking Active Sandboxes ==="
openshell sandbox list || true
