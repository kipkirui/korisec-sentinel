# schema-publish

Publish KoriSec JSON Schemas to the docs site (`korisec.com/schemas/`).

```bash
SCHEMA_PUBLISH_URL=https://korisec.com/schemas/ \
SCHEMA_PUBLISH_TOKEN=... \
python tools/schema-publish/publish.py
```

Dry-run mode (no network):

```bash
SCHEMA_PUBLISH_DRY_RUN=true python tools/schema-publish/publish.py
```

See `project_plan.md` §19.5 (versioning and release).