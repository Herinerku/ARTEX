# BloodHound CE — on-demand analysis stack

This is the **analysis half** of ARTEX's BloodHound integration (skill: `bloodhound`).
The *collection* half (the baked `bloodhound-ce-python` collector and the
`bloodhound-json` ingest that turns a collection file into ARTEX facts) runs inside the
ARTEX runtime. This stack is separate: an **operator-local BloodHound Community Edition
console** for computing *attack paths* (e.g. shortest path to Domain Admin) over data you
have already collected.

It is deliberately **not** part of the ARTEX runtime and **not** a `docker-compose.yml`
overlay:

- It performs **no collection** and makes **no contact with any target**. You feed it a
  collection file that was already gathered; it only graphs what is in that file.
- Every port binds to `127.0.0.1` only; the database ports are not published. Run it on a
  machine whose localhost is yours.
- The credentials in the compose file are the public upstream defaults — acceptable only
  because nothing is exposed off localhost. Set `NEO4J_SECRET` / `POSTGRES_PASSWORD` in a
  `.env` beside the compose file before using it anywhere shared.

## Use

```bash
# 1. Bring the stack up (operator machine, on its own — NOT with the ARTEX compose):
docker compose -f analysis/bloodhound/docker-compose.yml up -d

# 2. Get the one-time admin password BloodHound CE generates on first start:
docker compose -f analysis/bloodhound/docker-compose.yml logs bloodhound | grep -i "Initial Password"
```

3. Open <http://127.0.0.1:8080>, log in as `admin` with that password (you are prompted to
   reset it on first login).
4. Upload the collection: **Administration → File Ingest → Upload File(s)**, and select the
   collection `.zip` the `bloodhound` skill produced (or the API, `POST /api/v2/file-upload`).
   Wait for ingest to finish.
5. Run the built-in path queries — **Shortest Paths to Domain Admins**, **Shortest Paths to
   High Value Targets**, **Shortest Paths from Owned Principals** — or a custom Cypher query.
   These are the reachability chains the per-edge ARTEX facts cannot show on their own.
6. Corroborate a path before reporting it (the skill's step 3): a BloodHound path is a
   hypothesis until exercised. Record the confirmed path back in ARTEX with `record_fact` /
   `report_finding`, citing the node/edge identifiers.

## Tear down

The graph database holds **collected Active Directory data** for the engagement. When the
analysis is done, remove it:

```bash
# Stop the stack and DELETE the graph + app volumes (wipes the collected AD data):
docker compose -f analysis/bloodhound/docker-compose.yml down -v
```

Use `down` (without `-v`) only if you intend to resume the same analysis later; the data
stays in the named volumes until you `down -v`.

## Notes

- Pin `BLOODHOUND_TAG` (in `.env`) to a specific release instead of `latest` for a
  reproducible analysis environment.
- This stack is upstream BloodHound CE, adapted from the Apache-2.0 SpecterOps reference
  (`github.com/SpecterOps/BloodHound`, `examples/docker-compose`). Consult the upstream docs
  for query reference and API details.
