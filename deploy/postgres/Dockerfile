# Never built. Holds the Postgres image pin so Dependabot (docker ecosystem) proposes bumps and scan-latest scans it.
# The same digest must be in .github/workflows/ci.yml and deploy/quadlet/gatekeeper-db.container
# (scripts/check-pg-digest.sh fails CI if the three differ).
FROM docker.io/library/postgres:19-alpine@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f
